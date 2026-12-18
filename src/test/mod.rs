#[cfg(test)]
mod test {
    use crate::{
        bd::{BD, Bugs, load_sbom_components},
        bdu, get_excel, get_html, get_pdf_with_components, get_pdf_with_components_and_source,
        get_txt, sbom5,
    };
    use calamine::{Reader, Xlsx, open_workbook};

    use log::LevelFilter;
    use log::info;
    use std::sync::Once;
    use std::time::Instant;
    use std::{env, fs};

    fn init_test_logger() {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            let mut builder = env_logger::Builder::from_default_env();
            builder.is_test(true);
            if env::var("RUST_LOG").is_err() {
                builder.filter_level(LevelFilter::Info);
            }
            let _ = builder.try_init();
        });
    }

    fn test_database_url() -> String {
        env::var("BDU_TEST_DATABASE_URL")
            .unwrap_or_else(|_| "postgresql://bdu:bdu@localhost:5438/bdu".to_string())
    }

    #[tokio::test]
    async fn test_postgres() {
        init_test_logger();
        info!("Start test_postgres!!!!!");
        //let t = BD::default().await.expect("Error default");
        info!("Start connecting to DataBase.");
        let t = BD::new(&test_database_url()).await.expect("Error New");
        info!("Start updating DataBase.");
        match t.update().await {
            Ok(_) => println!("Well done"),
            Err(err) => println!("{}", err),
        }
    }

    #[tokio::test]
    async fn test_find_bug_bd_one_query() {
        init_test_logger();
        info!("Start test_find_bug_bd_one_query!!!!!");
        let start = Instant::now();
        // let t = BD::default().await.expect("Error connect");
        let t = BD::new(&test_database_url()).await.expect("Error New");
        match t.find(&"extra/cleaned_data.json".to_string(), false).await {
            Ok(k) => {
                for i in k {
                    println!(
                        "{}@{} {}",
                        i.component.name,
                        match i.component.version {
                            Some(v) => v,
                            None => {
                                "None".to_string()
                            }
                        },
                        i.vuln.id
                    );
                }
            }
            Err(err) => println!("[Error] {}", err),
        }
        let duration = start.elapsed();
        println!("Time elapsed in find_bug_bd_one_query() is: {:?}", duration);
    }

    #[tokio::test]
    async fn test_no_valid() {
        init_test_logger();
        info!("Start no valid json!!!!!");
        let start = Instant::now();
        // let t = BD::default().await.expect("Error connect");
        let t = BD::new(&test_database_url()).await.expect("Error New");
        match t.find(&"extra/no_valid.json".to_string(), false).await {
            Ok(k) => {
                for i in k {
                    println!(
                        "{}@{} {}",
                        i.component.name,
                        match i.component.version {
                            Some(v) => v,
                            None => {
                                "None".to_string()
                            }
                        },
                        i.vuln.id
                    );
                }
            }
            Err(err) => println!("[Error] {}", err),
        }
        let duration = start.elapsed();
        println!("Time elapsed in find_bug_bd_one_query() is: {:?}", duration);
    }

    #[tokio::test]
    async fn test_pdf() {
        let file_name = "test_pdf_report".to_string();
        //let t = BD::default().await.expect("Error connect");
        let t = BD::new(&test_database_url()).await.expect("Error New");
        let components = load_sbom_components(&"extra/cleaned_data.json".to_string())
            .expect("failed to collect components for PDF report");
        let bugs = t
            .find(&"extra/cleaned_data.json".to_string(), false)
            .await
            .expect("failed to collect vulnerabilities for PDF report");

        get_pdf_with_components_and_source(
            bugs,
            components,
            Some("extra/cleaned_data.json"),
            &file_name,
        )
        .expect("failed to create PDF report");

        assert!(std::path::Path::new(&format!("{}.pdf", file_name)).exists());

        //fs::remove_file(format!("{}.pdf", file_name)).expect("failed to delete pdf report");
    }

    #[tokio::test]
    async fn test_excel_file() {
        let t = BD::new(&test_database_url()).await.expect("Error New");
        match t.find(&"extra/cleaned_data.json".to_string(), false).await {
            Ok(bugs) => {
                match get_excel(bugs, &"test_excel".to_string()) {
                    Ok(_) => println!("Excel report created: test_excel.xlsx"),
                    Err(e) => println!("Excel generation failed: {}", e),
                };
            }
            Err(err) => println!("[Error] {}", err),
        }
    }

    #[test]
    fn test_excel() {
        let file_name = "test_excel_report".to_string();
        let report_path = format!("{}.xlsx", file_name);

        let bug = Bugs {
            component: sbom5::Component {
                name: "openssl".to_string(),
                version: Some("1.1.1".to_string()),
                ..Default::default()
            },
            vuln: bdu::Component {
                id: "BDU:2024-0001".to_string(),
                name_vuln: Some("Тестовая уязвимость".to_string()),
                desc_vuln: Some("Описание тестовой уязвимости".to_string()),
                versions: vec![bdu::Version {
                    name: "openssl".to_string(),
                    from: Some("1.0.0".to_string()),
                    to: Some("1.1.1".to_string()),
                    inclusive: true,
                    only: None,
                }],
                date: Some("2024-01-01".to_string()),
                severity: Some("Высокий".to_string()),
                exploit: Some("Да".to_string()),
                fix: Some("Обновить пакет".to_string()),
                source_sites: Some(vec!["https://example.com/advisory".to_string()]),
                info: Some("Дополнительная информация".to_string()),
                ..Default::default()
            },
        };

        get_excel(vec![bug], &file_name).expect("failed to create xlsx report");

        let mut workbook: Xlsx<_> =
            open_workbook(&report_path).expect("failed to open xlsx report");
        let range = workbook
            .worksheet_range("Report")
            .expect("failed to read report sheet");

        assert_eq!(
            range.get_value((0, 0)).expect("missing header").to_string(),
            "Компонент"
        );
        assert_eq!(
            range
                .get_value((1, 0))
                .expect("missing component")
                .to_string(),
            "openssl"
        );
        assert_eq!(
            range
                .get_value((1, 1))
                .expect("missing version")
                .to_string(),
            "1.1.1"
        );
        assert_eq!(
            range
                .get_value((1, 2))
                .expect("missing vuln id")
                .to_string(),
            "BDU:2024-0001"
        );
        assert_eq!(
            range
                .get_value((1, 3))
                .expect("missing vuln name")
                .to_string(),
            "Тестовая уязвимость"
        );
        assert_eq!(
            range
                .get_value((1, 4))
                .expect("missing vulnerable versions")
                .to_string(),
            "Уязвима с версии 1.0.0 по версию 1.1.1 включительно"
        );

        fs::remove_file(report_path).expect("failed to delete xlsx report");
    }

    #[test]
    fn test_excel_truncates_long_unicode_cells_without_panicking() {
        let file_name = format!("long-excel-report-{}", std::process::id());
        let report_path = format!("{}.xlsx", file_name);
        let long_version = "п".repeat(32_767);
        let bug = Bugs {
            component: sbom5::Component {
                name: "openssl".to_string(),
                version: Some("1.0.0".to_string()),
                ..Default::default()
            },
            vuln: bdu::Component {
                id: "BDU:2024-0001".to_string(),
                versions: vec![bdu::Version {
                    name: "openssl".to_string(),
                    only: Some(long_version),
                    ..Default::default()
                }],
                info: Some("_xorg.html _xпроверка".to_string()),
                ..Default::default()
            },
        };

        let result = std::panic::catch_unwind(|| get_excel(vec![bug], &file_name));
        assert!(
            result.is_ok(),
            "Excel generation must not panic on long Unicode"
        );
        result.unwrap().expect("failed to create long Excel report");
        let mut workbook: Xlsx<_> =
            open_workbook(&report_path).expect("failed to open xlsx report");
        let range = workbook
            .worksheet_range("Report")
            .expect("failed to read report sheet");
        let vulnerable_versions = range
            .get_value((1, 4))
            .expect("missing vulnerable versions")
            .to_string();
        assert!(vulnerable_versions.len() <= 32_767);
        assert!(vulnerable_versions.chars().count() < 32_767);
        assert!(vulnerable_versions.starts_with("Уязвима только версия "));
        assert!(vulnerable_versions.ends_with('п'));
        assert_eq!(
            range
                .get_value((1, 11))
                .expect("missing additional info")
                .to_string(),
            "_ xorg.html _ xпроверка"
        );
        fs::remove_file(report_path).expect("failed to delete xlsx report");
    }

    #[test]
    fn test_txt_escapes_untrusted_fields_and_preserves_report_fields() {
        let file_name = format!("txt-report-{}", std::process::id());
        let report_path = format!("{}.txt", file_name);
        let bug = Bugs {
            component: sbom5::Component {
                name: "openssl\nInjected record".to_string(),
                version: Some("1.1.1".to_string()),
                ..Default::default()
            },
            vuln: bdu::Component {
                id: "BDU:2024-0001".to_string(),
                name_vuln: Some("Тестовая уязвимость\tс табом".to_string()),
                desc_vuln: Some("Описание\nс новой строкой".to_string()),
                cvss2: Some("5.0".to_string()),
                cvss3: Some("7.5".to_string()),
                versions: vec![bdu::Version {
                    name: "openssl\nInjected record".to_string(),
                    from: Some("1.0.0".to_string()),
                    to: Some("1.1.1".to_string()),
                    inclusive: true,
                    only: None,
                }],
                date: Some("2024-01-01".to_string()),
                severity: Some("Высокий".to_string()),
                exploit: Some("Да".to_string()),
                fix: Some("Обновить пакет".to_string()),
                source_sites: Some(vec!["https://example.com/advisory".to_string()]),
                info: Some("Дополнительная информация".to_string()),
                ..Default::default()
            },
        };

        get_txt(&[bug], &file_name).expect("failed to create txt report");
        let report = fs::read_to_string(&report_path).expect("failed to read txt report");

        assert!(report.starts_with("Отчет Карги\nBDUParser v"));
        assert!(report.contains("Компонент: openssl\\nInjected record\n"));
        assert!(report.contains("Версия компонента: 1.1.1\n"));
        assert!(report.contains("Наименование уязвимости: Тестовая уязвимость\\tс табом\n"));
        assert!(report.contains("CVSS 2: 5.0\n"));
        assert!(report.contains("CVSS 3: 7.5\n"));
        assert!(report.contains("Описание уязвимости: Описание\\nс новой строкой\n"));
        assert!(report.contains("Информация об устранении: Обновить пакет\n"));
        assert!(report.contains("Информационные сайты: https://example.com/advisory\n"));
        assert!(!report.lines().any(|line| line == "Injected record"));
        assert!(report.is_char_boundary(report.len()));

        fs::remove_file(report_path).expect("failed to delete txt report");
    }

    #[test]
    fn test_html_escapes_untrusted_fields() {
        let file_name = format!("html-report-{}", std::process::id());
        let report_path = format!("{}.html", file_name);
        let bug = Bugs {
            component: sbom5::Component {
                name: "openssl <script>alert('x')</script>".to_string(),
                ..Default::default()
            },
            vuln: bdu::Component {
                id: "BDU:2026-0001\"><script>alert(1)</script>".to_string(),
                name_vuln: Some("<img src=x onerror=alert(1)>".to_string()),
                desc_vuln: Some("description & details".to_string()),
                source_sites: Some(vec!["https://example.test/?q=\"x\"&next=<bad>".to_string()]),
                ..Default::default()
            },
        };

        get_html(vec![bug], &file_name).expect("failed to create html report");
        let report = fs::read_to_string(&report_path).expect("failed to read html report");
        assert!(report.contains("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;"));
        assert!(report.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(report.contains("description &amp; details"));
        assert!(report.contains(
            "href=\"https://bdu.fstec.ru/vul/2026-0001&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;\""
        ));
        assert!(
            report.contains("href=\"https://example.test/?q=&quot;x&quot;&amp;next=&lt;bad&gt;\"")
        );
        assert!(!report.contains("<script>alert"));
        assert!(!report.contains("<img src=x"));
        assert!(!report.contains("href=\"https://bdu.fstec.ru/vul/2026-0001\"><script"));
        assert!(!report.contains(r#"href="https://example.test/?q="x"&next=<bad>"#));
        fs::remove_file(report_path).expect("failed to delete html report");
    }

    #[test]
    fn test_txt_report_creates_parent_directories() {
        let directory = env::temp_dir().join(format!("bdu-report-parent-{}", std::process::id()));
        let file_name = directory.join("nested/report");
        let report_path = file_name.with_extension("txt");
        let _ = fs::remove_dir_all(&directory);

        get_txt(&[], file_name.to_str().unwrap()).expect("failed to create nested txt report");
        assert!(report_path.exists());
        fs::remove_dir_all(directory).expect("failed to delete nested report directory");
    }

    #[test]
    fn test_html_report_creates_parent_directories() {
        let directory = env::temp_dir().join(format!("bdu-html-parent-{}", std::process::id()));
        let file_name = directory.join("nested/report");
        let report_path = file_name.with_extension("html");
        let _ = fs::remove_dir_all(&directory);
        let file_name = file_name.to_string_lossy().into_owned();

        get_html(Vec::new(), &file_name).expect("failed to create nested html report");
        assert!(report_path.exists());
        fs::remove_dir_all(directory).expect("failed to delete nested html report directory");
    }

    #[test]
    fn test_excel_report_creates_parent_directories() {
        let directory = env::temp_dir().join(format!("bdu-xlsx-parent-{}", std::process::id()));
        let file_name = directory.join("nested/report");
        let report_path = file_name.with_extension("xlsx");
        let _ = fs::remove_dir_all(&directory);

        get_excel(Vec::new(), &file_name.to_string_lossy().into_owned())
            .expect("failed to create nested xlsx report");
        assert!(report_path.exists());
        fs::remove_dir_all(directory).expect("failed to delete nested xlsx report directory");
    }

    #[test]
    fn test_pdf_report_creates_parent_directories() {
        let directory = env::temp_dir().join(format!("bdu-pdf-parent-{}", std::process::id()));
        let file_name = directory.join("nested/report");
        let report_path = file_name.with_extension("pdf");
        let _ = fs::remove_dir_all(&directory);

        get_pdf_with_components(
            Vec::new(),
            Vec::new(),
            &file_name.to_string_lossy().into_owned(),
        )
        .expect("failed to create nested pdf report");
        assert!(report_path.exists());
        fs::remove_dir_all(directory).expect("failed to delete nested pdf report directory");
    }

    #[tokio::test]
    async fn test_html() {
        let file_name = "dist/test_html_report".to_string();
        let t = BD::new(&test_database_url()).await.expect("Error New");
        let bugs = t
            .find(&"extra/cleaned_data.json".to_string(), false)
            .await
            .expect("failed to collect vulnerabilities for HTML report");

        get_html(bugs, &file_name).expect("failed to create HTML report");

        assert!(std::path::Path::new(&format!("{}.html", file_name)).exists());

        // fs::remove_file(format!("{}.html", file_name)).expect("failed to delete html report");
    }

    #[tokio::test]
    async fn test_typst() {
        let file_name = "test_typst_report".to_string();
        let report_path = format!("{}.pdf", file_name);

        let bug = Bugs {
            component: sbom5::Component {
                name: "openssl".to_string(),
                version: Some("1.1.1".to_string()),
                ..Default::default()
            },
            vuln: bdu::Component {
                id: "BDU:2024-0001".to_string(),
                name_vuln: Some("Тестовая уязвимость".to_string()),
                desc_vuln: Some("Описание тестовой уязвимости".to_string()),
                versions: vec![bdu::Version {
                    name: "openssl".to_string(),
                    from: Some("1.0.0".to_string()),
                    to: Some("1.1.1".to_string()),
                    inclusive: true,
                    only: None,
                }],
                date: Some("2024-01-01".to_string()),
                severity: Some("Высокий".to_string()),
                exploit: Some("Да".to_string()),
                fix: Some("Обновить пакет".to_string()),
                source_sites: Some(vec!["https://example.com/advisory".to_string()]),
                info: Some("Дополнительная информация".to_string()),
                ..Default::default()
            },
        };

        let components = vec![
            sbom5::Component {
                name: "openssl".to_string(),
                version: Some("1.1.1".to_string()),
                ..Default::default()
            },
            sbom5::Component {
                name: "zlib".to_string(),
                version: Some("1.2.13".to_string()),
                ..Default::default()
            },
        ];

        get_pdf_with_components(vec![bug], components, &file_name)
            .expect("failed to create typst pdf report");

        assert!(std::path::Path::new(&report_path).exists());

        // fs::remove_file(report_path).expect("failed to delete typst pdf report");
    }
}
