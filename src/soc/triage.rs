use super::{Pagination, PolicyChecks, Section, SocClient, TriageReport};
use crate::{
    AgentId, AgentRef, Batch, Error, Query, Result,
    domain::TimeRange,
    indexer::{self, AlertQuery, SearchOptions, SearchResponse, VulnerabilityQuery},
    manager::sca::{self, Policy},
};
use futures_util::{StreamExt, stream};
use jiff::Timestamp;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy)]
struct Page {
    offset: usize,
    limit: usize,
}

impl Page {
    fn query(self) -> Query {
        Query::new().offset(self.offset).limit(self.limit)
    }

    fn pagination(self, has_more: bool) -> Pagination {
        Pagination {
            offset: self.offset,
            limit: self.limit,
            has_more,
        }
    }
}

async fn batch_section<T>(
    future: impl Future<Output = Result<Batch<T>>>,
    page: Option<Page>,
) -> Section<Batch<T>> {
    match future.await {
        Ok(data) => {
            let offset = page.map_or(0, |page| page.offset);
            let has_more = data.has_more(offset);
            Section::Available {
                retrieved_at: Timestamp::now(),
                limited: offset > 0 || has_more || !data.is_success(),
                pagination: page.map(|page| page.pagination(has_more)),
                data,
            }
        }
        Err(error) => Section::unavailable(error),
    }
}

async fn search_section<T>(
    future: impl Future<Output = Result<SearchResponse<T>>>,
    page: Page,
) -> Section<SearchResponse<T>> {
    match future.await {
        Ok(data) => {
            let has_more = data.has_more(page.offset);
            Section::Available {
                retrieved_at: Timestamp::now(),
                limited: page.offset > 0 || has_more || !data.is_complete(),
                pagination: Some(page.pagination(has_more)),
                data,
            }
        }
        Err(error) => Section::unavailable(error),
    }
}

/// Triage collections that support independent offset pagination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum TriageSection {
    Packages,
    Processes,
    Ports,
    Services,
    Users,
    Policies,
    Files,
    Alerts,
    FileChanges,
    Vulnerabilities,
}

/// Bounds each triage section independently rather than setting a report-wide limit.
#[derive(Debug, Clone)]
#[must_use]
#[non_exhaustive]
pub struct TriageOptions {
    /// Restricts alerts and file changes, not inventory or vulnerability state.
    pub time: TimeRange,
    pub page_size: usize,
    pub minimum_alert_level: u8,
    /// Limits failed-check lookups within the returned policy page (1 to 100, default 20).
    pub max_policies: usize,
    pages: BTreeMap<TriageSection, Page>,
    checks_pages: BTreeMap<String, Page>,
}

impl TriageOptions {
    /// Defaults to 100 items per page, alert level 10 or higher and 20 policy lookups.
    pub fn new(time: TimeRange) -> Self {
        Self {
            time,
            page_size: 100,
            minimum_alert_level: 10,
            max_policies: 20,
            pages: BTreeMap::new(),
            checks_pages: BTreeMap::new(),
        }
    }

    /// Overrides pagination for one collection. Other sections keep their own pages.
    pub fn section_page(mut self, section: TriageSection, offset: usize, limit: usize) -> Self {
        self.pages.insert(section, Page { offset, limit });
        self
    }

    /// Overrides the failed-check page for one policy, independent of the policy list.
    pub fn policy_checks_page(
        mut self,
        policy_id: impl Into<String>,
        offset: usize,
        limit: usize,
    ) -> Self {
        self.checks_pages
            .insert(policy_id.into(), Page { offset, limit });
        self
    }

    /// The indexer queries for alerts, file changes and vulnerabilities.
    fn searches(&self, agent: &AgentId) -> (AlertQuery, AlertQuery, VulnerabilityQuery) {
        let alerts = self.page(TriageSection::Alerts);
        let changes = self.page(TriageSection::FileChanges);
        let vulnerabilities = self.page(TriageSection::Vulnerabilities);
        (
            AlertQuery::new(self.time.clone())
                .agent(agent)
                .minimum_level(self.minimum_alert_level)
                .page_size(alerts.limit)
                .options(SearchOptions::new().from(alerts.offset)),
            AlertQuery::new(self.time.clone())
                .agent(agent)
                .file_changes()
                .page_size(changes.limit)
                .options(SearchOptions::new().from(changes.offset)),
            VulnerabilityQuery::new()
                .agent(agent)
                .page_size(vulnerabilities.limit)
                .priority_order()
                .options(SearchOptions::new().from(vulnerabilities.offset)),
        )
    }

    fn validate(&self) -> Result<()> {
        if !(1..=100).contains(&self.max_policies) {
            return Err(Error::invalid("max_policies", "must be 1 to 100"));
        }
        if self.minimum_alert_level > 16 {
            return Err(Error::invalid("minimum_alert_level", "must be 0 to 16"));
        }

        // Validate every section before any of the concurrent requests can start.
        Query::validate_limit(self.page_size)?;
        indexer::validate_page_size("limit", self.page_size)?;
        for (section, page) in &self.pages {
            match section {
                TriageSection::Alerts
                | TriageSection::FileChanges
                | TriageSection::Vulnerabilities => {
                    indexer::validate_page_size("limit", page.limit)?;
                    indexer::validate_window("offset", page.offset, page.limit)?;
                }
                TriageSection::Packages
                | TriageSection::Processes
                | TriageSection::Ports
                | TriageSection::Services
                | TriageSection::Users
                | TriageSection::Policies
                | TriageSection::Files => Query::validate_limit(page.limit)?,
            }
        }
        for (policy_id, page) in &self.checks_pages {
            sca::validate_checks_page(policy_id, page.limit)?;
        }
        Ok(())
    }

    fn page(&self, section: TriageSection) -> Page {
        self.pages.get(&section).copied().unwrap_or(Page {
            offset: 0,
            limit: self.page_size,
        })
    }

    fn checks_page(&self, policy_id: &str) -> Page {
        self.checks_pages.get(policy_id).copied().unwrap_or(Page {
            offset: 0,
            limit: self.page_size,
        })
    }
}

impl SocClient {
    /// Collects bounded sections concurrently. Retrieval time is not collection
    /// time: inspect each source's scan/event timestamps before treating it as fresh.
    pub async fn triage(&self, agent: &AgentId, options: &TriageOptions) -> Result<TriageReport> {
        Box::pin(self.triage_inner(agent, options)).await
    }

    async fn triage_inner(&self, agent: &AgentId, options: &TriageOptions) -> Result<TriageReport> {
        options.validate()?;
        let packages_page = options.page(TriageSection::Packages);
        let processes_page = options.page(TriageSection::Processes);
        let ports_page = options.page(TriageSection::Ports);
        let services_page = options.page(TriageSection::Services);
        let users_page = options.page(TriageSection::Users);
        let policies_page = options.page(TriageSection::Policies);
        let files_page = options.page(TriageSection::Files);
        let alerts_page = options.page(TriageSection::Alerts);
        let changes_page = options.page(TriageSection::FileChanges);
        let vulnerabilities_page = options.page(TriageSection::Vulnerabilities);
        let packages_query = packages_page.query();
        let processes_query = processes_page.query();
        let ports_query = ports_page.query();
        let services_query = services_page.query();
        let users_query = users_page.query();
        let policies_query = policies_page.query();
        let files_query = files_page.query();
        let inventory = self.manager.inventory();
        let agents = self.manager.agents();
        let sca = self.manager.sca();
        let fim = self.manager.fim();
        let (alerts_query, changes_query, vulnerabilities_query) = options.searches(agent);
        let (
            identity,
            os,
            packages,
            processes,
            ports,
            services,
            users,
            policies,
            files,
            last_fim_scan,
            alerts,
            file_changes,
            vulnerabilities,
        ) = futures_util::join!(
            batch_section(agents.identity(agent), None),
            batch_section(inventory.os(agent), None),
            batch_section(
                inventory.packages(agent, &packages_query),
                Some(packages_page)
            ),
            batch_section(
                inventory.processes(agent, &processes_query),
                Some(processes_page)
            ),
            batch_section(inventory.ports(agent, &ports_query), Some(ports_page)),
            batch_section(
                inventory.services(agent, &services_query),
                Some(services_page)
            ),
            batch_section(inventory.users(agent, &users_query), Some(users_page)),
            batch_section(sca.policies(agent, &policies_query), Some(policies_page)),
            batch_section(fim.files(agent, &files_query), Some(files_page)),
            batch_section(fim.last_scan(agent), None),
            search_section(self.indexer.search_alerts(&alerts_query), alerts_page),
            search_section(self.indexer.search_alerts(&changes_query), changes_page),
            search_section(
                self.indexer.search_vulnerabilities(&vulnerabilities_query),
                vulnerabilities_page
            )
        );
        let failed_checks = self.failed_checks(agent, &policies, options).await;
        Ok(TriageReport {
            agent: AgentRef {
                deployment: self.deployment.clone(),
                agent_id: agent.clone(),
            },
            time: options.time.clone(),
            identity,
            os,
            packages,
            processes,
            ports,
            services,
            users,
            policies,
            failed_checks,
            files,
            last_fim_scan,
            alerts,
            file_changes,
            vulnerabilities,
        })
    }

    /// Failed checks for the first `max_policies` policies, four at a time.
    async fn failed_checks(
        &self,
        agent: &AgentId,
        policies: &Section<Batch<Policy>>,
        options: &TriageOptions,
    ) -> Section<Vec<PolicyChecks>> {
        let (data, limited) = match policies {
            Section::Available { data, limited, .. } => (data, *limited),
            Section::Unavailable { source, .. } => return Section::unavailable(source.clone()),
        };
        let limited = limited || data.affected_items.len() > options.max_policies;
        let policies: Vec<_> = data
            .affected_items
            .iter()
            .take(options.max_policies)
            .map(|policy| (policy.policy_id.clone(), policy.fail))
            .collect();

        let sca = self.manager.sca();
        let mut checks: Vec<_> = stream::iter(policies)
            .map(|(policy_id, expected_failures)| {
                let sca = &sca;
                let page = options.checks_page(&policy_id);
                async move {
                    let mut checks = batch_section(
                        sca.failed_checks(agent, &policy_id, page.query()),
                        Some(page),
                    )
                    .await;

                    // The first policy summary can arrive before the check records.
                    if let Some(expected) = expected_failures
                        && let Section::Available { data, limited, .. } = &mut checks
                        && usize::try_from(expected) != Ok(data.total_affected_items)
                    {
                        *limited = true;
                    }

                    PolicyChecks { policy_id, checks }
                }
            })
            .buffer_unordered(4)
            .collect()
            .await;
        checks.sort_by(|a, b| a.policy_id.cmp(&b.policy_id));
        let limited = limited
            || checks
                .iter()
                .any(|c| !matches!(c.checks, Section::Available { limited: false, .. }));
        Section::Available {
            retrieved_at: Timestamp::now(),
            limited,
            pagination: None,
            data: checks,
        }
    }
}
