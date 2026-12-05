//! Transfers one explicit custom content file, then reads back without replaying the write.
mod common;

use wazuh_rs::{
    Batch, Result,
    content::{ContentFiles, ContentKind},
};

struct TransferReport {
    dispatch: Result<Batch<String>>,
    stored_bytes_match: Result<bool>,
}

async fn transfer(
    source: &ContentFiles<'_>,
    target: &ContentFiles<'_>,
    filename: &str,
    overwrite: bool,
) -> Result<TransferReport> {
    let content = source.read(filename).await?;
    let dispatch = target.put(filename, &content, overwrite).await;
    let stored_bytes_match = target.read(filename).await.map(|stored| stored == content);
    Ok(TransferReport {
        dispatch,
        stored_bytes_match,
    })
}

#[tokio::main]
async fn main() -> common::Result<()> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: transfer_content rules|decoders|lists FILENAME [--directory DIRECTORY] [--overwrite]";
    let kind = match args.next().as_deref() {
        Some("rules") => ContentKind::Rules,
        Some("decoders") => ContentKind::Decoders,
        Some("lists") => ContentKind::Lists,
        _ => return Err(usage.into()),
    };
    let filename = args.next().ok_or(usage)?;
    let mut directory = None;
    let mut overwrite = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--directory" if directory.is_none() => directory = Some(args.next().ok_or(usage)?),
            "--overwrite" if !overwrite => overwrite = true,
            _ => return Err(usage.into()),
        }
    }

    let source = common::manager().await?;
    let target = common::manager_with_prefix("WAZUH_TARGET").await?;
    let mut source_files = source.content(kind);
    let mut target_files = target.content(kind);
    if let Some(directory) = directory {
        source_files = source_files.directory(&directory)?;
        target_files = target_files.directory(&directory)?;
    }
    let report = transfer(&source_files, &target_files, &filename, overwrite).await?;
    match &report.dispatch {
        Ok(batch) => println!("{}", serde_json::to_string_pretty(batch)?),
        Err(error) => {
            eprintln!("Upload receipt unavailable: {error}. The upload was not replayed.");
        }
    }
    match &report.stored_bytes_match {
        Ok(true) => println!(
            "Stored bytes match the requested file. This does not establish which write produced them."
        ),
        Ok(false) => eprintln!(
            "Stored bytes differ. XML normalization or another writer may explain the difference; the intended state needs inspection."
        ),
        Err(error) => eprintln!("Read-back failed: {error}"),
    }
    println!("Ruleset activation and ingestion remain separate checks.");

    let batch = report.dispatch?;
    if !batch.is_success() {
        return Err("manager reported file failures".into());
    }
    if !report.stored_bytes_match? {
        return Err("stored content requires inspection".into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod mock;

#[cfg(test)]
mod tests {
    use super::*;
    use mock::{Reply, Server, options};
    use serde_json::json;
    use wazuh_rs::{Error, ManagerAuth, ManagerClient};

    #[tokio::test]
    async fn lost_receipts_and_readback_failures_never_replay_uploads() {
        let content = "<!-- kept -->\n<group name=\"custom\"></group>\n";
        let source = Server::start(move |_| Reply::text(200, content)).await;
        for readback_fails in [false, true] {
            let target = Server::start(move |request| {
                assert_eq!(request.path, "/rules/files/custom.xml");
                assert_eq!(
                    request.query.get("relative_dirname").map(String::as_str),
                    Some("etc/rules")
                );
                match request.method.as_str() {
                    "PUT" => {
                        assert_eq!(request.bytes, content.as_bytes());
                        assert_eq!(request.query["overwrite"], "false");
                        Reply::text(200, &"x".repeat(1024))
                    }
                    "GET" if readback_fails => Reply::json(403, json!({"error":4000})),
                    "GET" => Reply::text(200, content),
                    _ => panic!("unexpected request"),
                }
            })
            .await;
            let target_client = ManagerClient::builder(&target.url, ManagerAuth::bearer("token"))
                .connection(options().max_response_bytes(256))
                .build()
                .unwrap();
            let source_client = source.manager();
            let source_files = source_client
                .content(ContentKind::Rules)
                .directory("etc/rules")
                .unwrap();
            let target_files = target_client
                .content(ContentKind::Rules)
                .directory("etc/rules")
                .unwrap();
            let report = transfer(&source_files, &target_files, "custom.xml", false)
                .await
                .unwrap();
            assert!(matches!(
                report.dispatch,
                Err(Error::ResponseTooLarge { .. })
            ));
            if readback_fails {
                assert!(report.stored_bytes_match.is_err());
            } else {
                assert!(report.stored_bytes_match.unwrap());
            }
            assert_eq!(
                target
                    .requests()
                    .iter()
                    .filter(|request| request.method == "PUT")
                    .count(),
                1
            );
            assert_eq!(target.requests().len(), 2);
        }
    }
}
