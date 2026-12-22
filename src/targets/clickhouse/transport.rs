use super::{config::Config, event::COLUMN_NAMES, spool};
use anyhow::Context;
use std::{fs, io, path::PathBuf, time::Duration};
use tokio_stream::wrappers::ReceiverStream;

pub struct Transport {
    client: reqwest::Client,
    config: Config,
    password: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::targets::clickhouse::event::Event;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use std::sync::Arc;

    #[test]
    fn invalid_tls_settings_fail_at_startup() {
        for settings in [
            "endpoint = 'http://localhost'\n[tls]",
            "[tls]\ncert_file = 'client.pem'",
            "[tls]\nkey_file = 'client.key'",
            "[tls]\ncertificate_auth = true",
            "password_file = 'pw'\n[tls]\ncert_file = 'c'\nkey_file = 'k'\ncertificate_auth = true",
        ] {
            let settings = if settings.starts_with("endpoint") {
                settings.to_owned()
            } else {
                format!("endpoint = 'https://localhost'\n{settings}")
            };
            let config: Config = toml::from_str(&settings).unwrap();
            assert!(config.validate().is_err(), "{settings}");
        }
        let ca = tempfile::NamedTempFile::new().unwrap();
        let mut config: Config =
            toml::from_str("endpoint = 'https://localhost'\n[tls]").unwrap();
        config.tls.as_mut().unwrap().ca_file = Some(ca.path().into());
        assert!(Transport::new(config)
            .err()
            .unwrap()
            .to_string()
            .contains("no certificates"));
    }

    #[test]
    fn client_identity_supports_both_clickhouse_logins() {
        let dir = tempfile::tempdir().unwrap();
        let cert =
            rcgen::generate_simple_self_signed(vec!["localhost".into()])
                .unwrap();
        let write_pem = |name: &str, label: &str, der: &[u8]| {
            let path = dir.path().join(name);
            let data = STANDARD.encode(der);
            fs::write(
                &path,
                format!(
                    "-----BEGIN {label}-----\n{data}\n-----END {label}-----"
                ),
            )
            .unwrap();
            path
        };
        let cert_file =
            write_pem("client.pem", "CERTIFICATE", cert.cert.der());
        let key_file = write_pem(
            "client.key",
            "PRIVATE KEY",
            &cert.key_pair.serialize_der(),
        );
        let mut config = Config {
            endpoint: "https://localhost".into(),
            username: "writer".into(),
            ..Default::default()
        };
        let binding = config.binding();
        config.tls = Some(super::super::config::TlsConfig {
            ca_file: Some(cert_file.clone()),
            cert_file: Some(cert_file),
            key_file: Some(key_file),
            certificate_auth: true,
        });
        assert_eq!(config.binding(), binding);
        let request = Transport::new(config.clone())
            .unwrap()
            .request()
            .build()
            .unwrap();
        assert_eq!(
            request.headers()["X-ClickHouse-SSL-Certificate-Auth"],
            "on"
        );
        assert_eq!(request.headers()["X-ClickHouse-User"], "writer");
        assert!(!request.headers().contains_key("Authorization"));

        config.tls.as_mut().unwrap().certificate_auth = false;
        let request = Transport::new(config.clone())
            .unwrap()
            .request()
            .build()
            .unwrap();
        assert!(request.headers().contains_key("Authorization"));
        assert!(!request
            .headers()
            .contains_key("X-ClickHouse-SSL-Certificate-Auth"));
        assert!(!request.headers().contains_key("X-ClickHouse-User"));

        let other = rcgen::KeyPair::generate().unwrap();
        write_pem("client.key", "PRIVATE KEY", &other.serialize_der());
        assert!(Transport::new(config).is_err());
    }

    fn integration_transport() -> (Transport, String) {
        let settings = match std::env::var_os("NETOM_CLICKHOUSE_TEST_CONFIG") {
            Some(path) => toml::from_str(&fs::read_to_string(path).unwrap()).unwrap(),
            None => Config {
                endpoint: std::env::var("NETOM_CLICKHOUSE_TEST_ENDPOINT")
                    .expect("set NETOM_CLICKHOUSE_TEST_ENDPOINT or NETOM_CLICKHOUSE_TEST_CONFIG"),
                ..Default::default()
            },
        };
        let table = format!("test_{}", uuid::Uuid::new_v4().simple());
        let transport = Transport::new(Config {
            database: "netom_test".into(),
            table: table.clone(),
            ..settings
        })
        .unwrap();
        (transport, table)
    }

    // Run explicitly against an operator-selected test database. Leaves the
    // table intact on failure for inspection; never truncates an existing one.
    #[tokio::test]
    #[ignore = "requires a ClickHouse endpoint and netom_test database"]
    async fn real_clickhouse_binary_roundtrip_and_retry() {
        let (t, table) = integration_transport();
        let ddl = include_str!("../../../docs/clickhouse/schema.sql")
            .split("CREATE VIEW")
            .next()
            .unwrap()
            .replace(
                "CREATE TABLE events",
                &format!("CREATE TABLE netom_test.{table}"),
            );
        Transport::response(t.request().body(ddl).send().await.unwrap())
            .await
            .unwrap();
        t.check().await.unwrap();
        let dir = std::env::temp_dir()
            .join(format!("netom-ch-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let mut s = spool::Segment::create(&dir).unwrap();
        let mut body = Vec::new();
        for seq in 0..10000 {
            Event {
                seq,
                received_ms: chrono::Utc::now().timestamp_millis(),
                expires: u32::MAX,
                class: 1,
                kind: 1,
                afi: 1,
                safi: 1,
                prefix: "192.0.2.0"
                    .parse()
                    .map(crate::targets::clickhouse::event::ip_bytes)
                    .unwrap(),
                prefix_len: 24,
                path_id: Some(42),
                attrs: Arc::from([0, 1, 128, 99, 3, 0, 255, 128]),
                ..Default::default()
            }
            .encode(&mut body);
        }
        s.append(&body, 10000).unwrap();
        let path = s.seal().unwrap();
        assert_eq!(t.insert(path.clone()).await.unwrap(), 10000);
        assert_eq!(t.insert(path).await.unwrap(), 10000);
        let sql = format!("SELECT count(), uniqExact(event_seq), hex(any(raw_attrs)), any(path_id), toString(any(prefix_addr)) FROM netom_test.{table} FORMAT TabSeparated");
        let result = Transport::response(
            t.request().query(&[("query", sql)]).send().await.unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            result.trim(),
            "10000\t10000\t80630300FF80\t42\t::ffff:192.0.2.0"
        );
        Transport::response(
            t.request()
                .body(format!("DROP TABLE netom_test.{table}"))
                .send()
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    // An RFC 8669 Prefix-SID (type 40) is an attribute netom never models —
    // routecore leaves it Unimplemented — so raw_attrs is the only record that
    // one arrived. Insert the well-formed shape and the two malformed ones
    // that reset sessions on some equipment, then prove ClickHouse returns
    // every byte and that the operator TLV walk actually finds type 40.
    #[tokio::test]
    #[ignore = "requires a ClickHouse endpoint and netom_test database"]
    async fn real_clickhouse_preserves_prefix_sid_attribute() {
        let (t, table) = integration_transport();
        let ddl = include_str!("../../../docs/clickhouse/schema.sql")
            .split("CREATE VIEW")
            .next()
            .unwrap()
            .replace(
                "CREATE TABLE events",
                &format!("CREATE TABLE netom_test.{table}"),
            );
        Transport::response(t.request().body(ddl).send().await.unwrap())
            .await
            .unwrap();
        t.check().await.unwrap();

        // (attribute value length, inner TLV length, expected attrs_parse_ok).
        // Row 1 is well formed. Row 2 keeps valid outer framing — every parser
        // walks past it — but the Label-Index TLV overruns the attribute.
        // Row 3 overruns the attribute length itself, so derivation fails.
        let shapes: [(u8, u16, u8); 3] =
            [(10, 7, 1), (10, 0x00FF, 1), (0xFF, 7, 0)];
        let blob = |value_len: u8, tlv_len: u16| {
            let mut raw = vec![0, 1, 64, 1, 1, 0, 64, 2, 10, 2, 2];
            raw.extend_from_slice(&65000u32.to_be_bytes());
            raw.extend_from_slice(&65001u32.to_be_bytes());
            raw.extend_from_slice(&[0xC0, 40, value_len, 1]);
            raw.extend_from_slice(&tlv_len.to_be_bytes());
            raw.extend_from_slice(&[0, 0, 0, 0, 0, 0, 100]);
            raw.extend_from_slice(&[0xC0, 8, 4, 0xFD, 0xE8, 0, 7]);
            raw
        };

        let dir = std::env::temp_dir()
            .join(format!("netom-ch-sid-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let mut s = spool::Segment::create(&dir).unwrap();
        let mut body = Vec::new();
        for (seq, (value_len, tlv_len, _)) in shapes.iter().enumerate() {
            Event {
                seq: seq as u64,
                received_ms: chrono::Utc::now().timestamp_millis(),
                expires: u32::MAX,
                class: 1,
                kind: 1,
                afi: 1,
                safi: 1,
                prefix: "192.0.2.0"
                    .parse()
                    .map(crate::targets::clickhouse::event::ip_bytes)
                    .unwrap(),
                prefix_len: 24,
                attrs: Arc::from(blob(*value_len, *tlv_len)),
                ..Default::default()
            }
            .encode(&mut body);
        }
        s.append(&body, shapes.len() as u32).unwrap();
        assert_eq!(
            t.insert(s.seal().unwrap()).await.unwrap(),
            shapes.len() as u32
        );

        // Every byte back, and the AS_PATH either side of the attribute still
        // derived for the two rows whose outer framing is valid.
        let sql = format!(
            "SELECT event_seq, hex(raw_attrs), attrs_parse_ok, as_path \
             FROM netom_test.{table} ORDER BY event_seq FORMAT TabSeparated"
        );
        let rows = Transport::response(
            t.request().query(&[("query", sql)]).send().await.unwrap(),
        )
        .await
        .unwrap();
        let rows: Vec<&str> = rows.trim().lines().collect();
        assert_eq!(rows.len(), shapes.len());
        for (seq, (value_len, tlv_len, ok)) in shapes.iter().enumerate() {
            let stored = blob(*value_len, *tlv_len);
            let want_hex = stored[2..]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<String>();
            let want_path = if *ok == 1 { "[65000,65001]" } else { "[]" };
            assert_eq!(
                rows[seq],
                format!("{seq}\t{want_hex}\t{ok}\t{want_path}")
            );
        }

        // The same attribute walk an operator runs over production: the byte
        // pattern alone is not enough (it matches inside other attributes'
        // payloads), so this pins that type 40 is found at a real TLV
        // boundary, in the two rows whose outer framing lets a walk reach it.
        let sql = format!(
            r#"WITH
  ((s, p) -> reinterpretAsUInt8(substring(s, p, 1))) AS B,
  ((s, p) -> if(bitAnd(B(s, p), 16) != 0, B(s, p+2)*256 + B(s, p+3), B(s, p+2))) AS ALEN,
  ((s, p) -> if(bitAnd(B(s, p), 16) != 0, 4, 3)) AS AHDR,
  arrayFold(
    (acc, i) -> if(
      acc.1 = 0 OR acc.1 + 2 > length(raw_attrs),
      (toUInt32(0), acc.2),
      if(acc.1 + AHDR(raw_attrs, acc.1) + ALEN(raw_attrs, acc.1) > length(raw_attrs) + 1,
         (toUInt32(0), arrayPushBack(acc.2, toUInt16(256))),
         (toUInt32(acc.1 + AHDR(raw_attrs, acc.1) + ALEN(raw_attrs, acc.1)),
          arrayPushBack(acc.2, toUInt16(B(raw_attrs, acc.1 + 1)))))
    ),
    range(64), (toUInt32(1), emptyArrayUInt16())
  ).2 AS types
SELECT countIf(has(types, 40)), countIf(has(types, 256))
FROM netom_test.{table} FORMAT TabSeparated"#
        );
        let walked = Transport::response(
            t.request().query(&[("query", sql)]).send().await.unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(walked.trim(), "2\t1");

        Transport::response(
            t.request()
                .body(format!("DROP TABLE netom_test.{table}"))
                .send()
                .await
                .unwrap(),
        )
        .await
        .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
impl Transport {
    pub fn new(config: Config) -> anyhow::Result<Self> {
        config.validate().map_err(anyhow::Error::msg)?;
        let password = config
            .password_file
            .as_ref()
            .map(std::fs::read_to_string)
            .transpose()?
            .unwrap_or_default()
            .trim_end_matches(['\r', '\n'])
            .to_owned();
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(config.request_timeout_seconds));
        if let Some(tls) = &config.tls {
            if let Some(path) = &tls.ca_file {
                let pem = fs::read(path)
                    .context("reading ClickHouse tls.ca_file")?;
                let roots = reqwest::Certificate::from_pem_bundle(&pem)
                    .context("parsing ClickHouse tls.ca_file")?;
                anyhow::ensure!(
                    !roots.is_empty(),
                    "tls.ca_file contains no certificates"
                );
                builder = builder.tls_built_in_root_certs(false);
                for root in roots {
                    builder = builder.add_root_certificate(root);
                }
            }
            if let (Some(cert), Some(key)) = (&tls.cert_file, &tls.key_file) {
                let mut pem = fs::read(cert)
                    .context("reading ClickHouse tls.cert_file")?;
                pem.push(b'\n');
                pem.extend(
                    fs::read(key)
                        .context("reading ClickHouse tls.key_file")?,
                );
                builder = builder.identity(reqwest::Identity::from_pem(&pem)
                    .context("parsing ClickHouse client certificate and private key")?);
            }
        }
        let client =
            builder.build().context("building ClickHouse HTTP client")?;
        Ok(Self {
            client,
            config,
            password,
        })
    }
    fn request(&self) -> reqwest::RequestBuilder {
        let request = self
            .client
            .post(&self.config.endpoint)
            // A nonempty body forces Content-Length even for URL-only queries.
            // ClickHouse rejects POSTs lacking both length and chunked framing.
            .body("\n");
        if self
            .config
            .tls
            .as_ref()
            .is_some_and(|tls| tls.certificate_auth)
        {
            request
                .header("X-ClickHouse-SSL-Certificate-Auth", "on")
                .header("X-ClickHouse-User", &self.config.username)
        } else {
            request.basic_auth(&self.config.username, Some(&self.password))
        }
    }
    async fn response(response: reqwest::Response) -> anyhow::Result<String> {
        let status = response.status();
        // Even HTTP 200 can carry a ClickHouse error in the body. Successful
        // inserts have an empty body. Bound error responses to avoid an OOM.
        let mut response = response;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            anyhow::ensure!(
                body.len() + chunk.len() <= 65536,
                "oversized ClickHouse response"
            );
            body.extend_from_slice(&chunk);
        }
        let text = String::from_utf8_lossy(&body).into_owned();
        anyhow::ensure!(
            status.is_success(),
            "ClickHouse HTTP {status}: {text}"
        );
        Ok(text)
    }
    pub async fn check(&self) -> anyhow::Result<()> {
        let response = self
            .request()
            .query(&[("query", "SELECT version()")])
            .send()
            .await?;
        let version = Self::response(response).await?;
        let mut v = version.trim().split('.').take(2).map(str::parse::<u32>);
        let major = v.next().transpose()?.unwrap_or(0);
        let minor = v.next().transpose()?.unwrap_or(0);
        anyhow::ensure!(
            (major, minor) >= (25, 8),
            "ClickHouse >=25.8 required; found {version}"
        );
        // Resolve every required column before admitting new observations.
        let sql = format!(
            "SELECT {COLUMN_NAMES} FROM {}.{} LIMIT 0",
            self.config.database, self.config.table
        );
        let result = Self::response(
            self.request().query(&[("query", &sql)]).send().await?,
        )
        .await?;
        anyhow::ensure!(
            result.trim().is_empty(),
            "unexpected schema-check response: {result}"
        );
        let sql = format!("SELECT name, type FROM system.columns WHERE database = '{}' AND table = '{}' FORMAT JSON", self.config.database, self.config.table);
        let body = Self::response(
            self.request().query(&[("query", sql)]).send().await?,
        )
        .await?;
        let description: serde_json::Value = serde_json::from_str(&body)?;
        let types = [
            "UInt16",
            "FixedString(16)",
            "FixedString(16)",
            "UInt64",
            "DateTime64(3, 'UTC')",
            "DateTime",
            "UInt8",
            "UInt8",
            "FixedString(16)",
            "UInt32",
            "Nullable(UInt32)",
            "UInt16",
            "UInt8",
            "IPv6",
            "UInt8",
            "UInt8",
            "UInt8",
            "String",
            "Array(UInt32)",
            "Array(UInt32)",
            "Array(UInt32)",
            "Array(FixedString(12))",
            "Array(FixedString(8))",
            "Nullable(IPv6)",
            "Nullable(UInt32)",
            "Nullable(UInt32)",
            "UInt8",
            "String",
        ];
        let columns = description["data"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("invalid schema response"))?;
        for (name, typ) in COLUMN_NAMES.split(',').zip(types) {
            anyhow::ensure!(
                columns
                    .iter()
                    .any(|c| c["name"] == name && c["type"] == typ),
                "schema mismatch: {name} must have type {typ}"
            );
        }
        // Verify the retry prerequisite on this table (not the global default).
        let sql = format!(
            "SHOW CREATE TABLE {}.{}",
            self.config.database, self.config.table
        );
        let ddl = Self::response(
            self.request().query(&[("query", &sql)]).send().await?,
        )
        .await?;
        anyhow::ensure!(ddl.contains("ENGINE = MergeTree") && ddl.contains("non_replicated_deduplication_window = ") && !ddl.contains("non_replicated_deduplication_window = 0"), "v1 requires local MergeTree with non_replicated_deduplication_window > 0");
        Ok(())
    }
    pub async fn insert(&self, path: PathBuf) -> anyhow::Result<u32> {
        // Validate the entire file before sending even its first byte. Replay
        // also checks frames so detected on-disk corruption is never ACKed.
        let p = path.clone();
        let (token, rows) =
            tokio::task::spawn_blocking(move || spool::validate(&p))
                .await??;
        if rows == 0 {
            return Ok(0);
        }
        let (tx, rx) =
            tokio::sync::mpsc::channel::<Result<bytes::Bytes, io::Error>>(2);
        let reader = tokio::task::spawn_blocking(move || {
            spool::replay(&path, |bytes| {
                tx.blocking_send(Ok(bytes.into())).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "insert cancelled",
                    )
                })
            })
        });
        let sql = format!(
            "INSERT INTO {}.{} ({COLUMN_NAMES}) FORMAT RowBinary",
            self.config.database, self.config.table
        );
        let result = self
            .request()
            .query(&[
                ("query", sql.as_str()),
                ("insert_deduplication_token", &token),
                ("insert_deduplicate", "1"),
                ("async_insert", "0"),
                ("wait_end_of_query", "1"),
                ("input_format_parallel_parsing", "0"),
                ("max_insert_threads", "1"),
                ("max_insert_block_size", "2000000"),
                ("min_insert_block_size_rows", "2000000"),
                ("min_insert_block_size_bytes", "1073741824"),
            ])
            .body(reqwest::Body::wrap_stream(ReceiverStream::new(rx)))
            .send()
            .await;
        // Sending failure drops the request stream and unblocks the reader.
        let response = match result {
            Ok(response) => Self::response(response).await,
            Err(e) => Err(e.into()),
        };
        reader.await??;
        let body = response?;
        anyhow::ensure!(
            body.trim().is_empty(),
            "ClickHouse insert error: {body}"
        );
        Ok(rows)
    }
}
