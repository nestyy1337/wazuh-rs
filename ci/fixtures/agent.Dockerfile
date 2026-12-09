ARG AGENT_BASE
FROM ${AGENT_BASE}
ARG UBUNTU_SNAPSHOT
COPY ca-certificates.deb /tmp/ca-certificates.deb
RUN dpkg-deb -x /tmp/ca-certificates.deb /tmp/ca-bootstrap \
    && mkdir -p /etc/ssl/certs \
    && cat /tmp/ca-bootstrap/usr/share/ca-certificates/mozilla/*.crt > /etc/ssl/certs/ca-certificates.crt \
    && rm -rf /tmp/ca-bootstrap /tmp/ca-certificates.deb /etc/apt/sources.list.d/* \
    && printf 'deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://snapshot.ubuntu.com/ubuntu/%s/ %s main universe\n' \
      "$UBUNTU_SNAPSHOT" jammy "$UBUNTU_SNAPSHOT" jammy-updates "$UBUNTU_SNAPSHOT" jammy-security > /etc/apt/sources.list
# snapshot.ubuntu.com returns intermittent 5xx errors; apt retries them with backoff.
RUN printf 'Acquire::Retries "8";\n' > /etc/apt/apt.conf.d/80-retries \
    && apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates lsb-release debconf adduser procps \
    && rm -rf /var/lib/apt/lists/*
COPY wazuh-agent.deb /tmp/wazuh-agent.deb
RUN dpkg -i /tmp/wazuh-agent.deb && rm /tmp/wazuh-agent.deb \
    && rm -f /var/ossec/ruleset/sca/*.yml /var/ossec/ruleset/sca/*.yaml
COPY agent.conf /var/ossec/etc/ossec.conf
COPY sca.yaml /var/ossec/etc/wazuh-rs-sca.yaml
COPY marker.sh /var/ossec/active-response/bin/wazuh-rs-marker
RUN set -eu; for fixture in vulnerable:1.0.0 safe:3.0.0; do \
      fixture_name=${fixture%:*}; fixture_version=${fixture#*:}; \
      mkdir -p /tmp/fixture-package/DEBIAN; \
      printf 'Package: wazuh-rs-%s\nVersion: %s\nArchitecture: all\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\nDescription: harmless wazuh-rs scanner fixture\n' \
        "$fixture_name" "$fixture_version" > /tmp/fixture-package/DEBIAN/control; \
      dpkg-deb --build /tmp/fixture-package /tmp/fixture-package.deb; \
      dpkg -i /tmp/fixture-package.deb; \
      rm -rf /tmp/fixture-package /tmp/fixture-package.deb; \
    done
COPY agent-entrypoint.sh /entrypoint.sh
RUN chown root:wazuh /var/ossec/etc/ossec.conf /var/ossec/etc/wazuh-rs-sca.yaml /var/ossec/active-response/bin/wazuh-rs-marker \
    && chmod 640 /var/ossec/etc/ossec.conf /var/ossec/etc/wazuh-rs-sca.yaml \
    && chmod 750 /var/ossec/active-response/bin/wazuh-rs-marker \
    && chmod 755 /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
