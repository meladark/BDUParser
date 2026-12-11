use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process,
    str::FromStr,
};

use bdu_parser::{
    bd::{BD, load_sbom_components},
    cyclonedx::{BomFormat, SpecVersion, convert_bytes},
    get_excel, get_html, get_pdf_with_components_and_source,
};
use clap::{Parser, Subcommand};

#[path = "bdu/output.rs"]
mod output;
use output::{OutputMode, render_scan_human, scan_envelope};

#[derive(Debug, Parser)]
#[command(name = "bdu", version, about = "Analyze CycloneDX SBOMs against BDU")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Version,
    Convert {
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        input_format: Option<String>,
        #[arg(long)]
        output_format: Option<String>,
        #[arg(long)]
        output_version: Option<String>,
        #[arg(long, value_enum)]
        output_mode: Option<OutputMode>,
        #[arg(long)]
        quiet: bool,
    },
    Update {
        #[arg(long, default_value = "bdu.sqlite")]
        database: String,
        #[arg(long, value_enum)]
        output_mode: Option<OutputMode>,
    },
    Scan {
        sbom: PathBuf,
        #[arg(long, default_value = "bdu.sqlite")]
        database: String,
        #[arg(long)]
        full: bool,
        #[arg(long)]
        json: bool,
        #[arg(long, value_enum)]
        output_mode: Option<OutputMode>,
    },
    Report {
        sbom: PathBuf,
        #[arg(long, default_value = "bdu.sqlite")]
        database: String,
        #[arg(long, default_value = "report")]
        output_prefix: String,
        #[arg(long)]
        full: bool,
        #[arg(long, value_enum)]
        output_mode: Option<OutputMode>,
    },
}

struct CliError {
    code: u8,
    message: String,
}

impl CliError {
    fn usage(message: impl Into<String>) -> Self {
        Self {
            code: 2,
            message: message.into(),
        }
    }

    fn runtime(message: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: message.into(),
        }
    }
}

fn main() {
    if let Err(error) = run(Cli::parse()) {
        eprintln!("error: {}", error.message);
        process::exit(error.code.into());
    }
}

fn run(cli: Cli) -> Result<(), CliError> {
    match cli.command {
        Commands::Version => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Commands::Convert {
            input,
            output,
            input_format,
            output_format,
            output_version,
            ..
        } => convert(input, output, input_format, output_format, output_version),
        Commands::Update { database, .. } => run_async(update(database)),
        Commands::Scan {
            sbom,
            database,
            full,
            json,
            output_mode,
        } => run_async(scan(sbom, database, full, json, output_mode)),
        Commands::Report {
            sbom,
            database,
            output_prefix,
            full,
            ..
        } => run_async(report(sbom, database, output_prefix, full)),
    }
}

fn convert(
    input: Option<PathBuf>,
    output: Option<PathBuf>,
    input_format: Option<String>,
    output_format: Option<String>,
    output_version: Option<String>,
) -> Result<(), CliError> {
    let input_bytes = match &input {
        Some(path) => fs::read(path).map_err(|error| CliError::runtime(error.to_string()))?,
        None => {
            let mut bytes = Vec::new();
            io::stdin()
                .read_to_end(&mut bytes)
                .map_err(|error| CliError::runtime(error.to_string()))?;
            bytes
        }
    };
    let input_format = input_format
        .as_deref()
        .map(BomFormat::from_str)
        .transpose()
        .map_err(|error| CliError::usage(error.to_string()))?;
    let output_format = output_format
        .as_deref()
        .map(BomFormat::from_str)
        .transpose()
        .map_err(|error| CliError::usage(error.to_string()))?
        .or_else(|| output.as_deref().and_then(format_from_path));
    let output_format = output_format.ok_or_else(|| {
        CliError::usage("output format is required when output is stdout or has no known extension")
    })?;
    let output_version = output_version
        .as_deref()
        .map(SpecVersion::from_str)
        .transpose()
        .map_err(|error| CliError::usage(error.to_string()))?;

    let result = convert_bytes(&input_bytes, input_format, output_format, output_version)
        .map_err(|error| CliError::runtime(error.to_string()))?;
    for warning in result.warnings {
        eprintln!("warning: {}", warning);
    }
    match output {
        Some(path) => {
            fs::write(path, result.output).map_err(|error| CliError::runtime(error.to_string()))
        }
        None => io::stdout()
            .write_all(&result.output)
            .map_err(|error| CliError::runtime(error.to_string())),
    }
}

fn format_from_path(path: &Path) -> Option<BomFormat> {
    path.extension()
        .and_then(|extension| extension.to_str())
        .and_then(|extension| BomFormat::from_str(extension).ok())
}

fn run_async<F>(future: F) -> Result<(), CliError>
where
    F: std::future::Future<Output = Result<(), CliError>>,
{
    tokio::runtime::Runtime::new()
        .map_err(|error| CliError::runtime(error.to_string()))?
        .block_on(future)
}

async fn update(database: String) -> Result<(), CliError> {
    let db = BD::from_database_url(&database)
        .await
        .map_err(CliError::runtime)?;
    let new_records = db.update().await.map_err(CliError::runtime)?;
    println!(
        "{}",
        serde_json::json!({"updated": true, "new_records": new_records})
    );
    Ok(())
}

async fn scan(
    sbom: PathBuf,
    database: String,
    full: bool,
    json_output: bool,
    output_mode: Option<OutputMode>,
) -> Result<(), CliError> {
    let output_mode = resolve_output_mode(output_mode, json_output)?;
    let db = BD::from_database_url(&database)
        .await
        .map_err(CliError::runtime)?;
    let sbom_path = sbom.to_string_lossy().into_owned();
    let bugs = db.find(&sbom_path, full).await.map_err(CliError::runtime)?;
    match output_mode {
        OutputMode::Json => println!(
            "{}",
            serde_json::to_string_pretty(&scan_envelope(&sbom_path, &database, full, &bugs,))
                .map_err(|error| CliError::runtime(error.to_string()))?
        ),
        OutputMode::Human => print!("{}", render_scan_human(&sbom_path, &database, full, &bugs)),
    }
    Ok(())
}

fn resolve_output_mode(
    output_mode: Option<OutputMode>,
    json_alias: bool,
) -> Result<OutputMode, CliError> {
    if json_alias && output_mode.is_some() {
        return Err(CliError::usage(
            "--json cannot be combined with --output-mode",
        ));
    }
    Ok(if json_alias {
        OutputMode::Json
    } else {
        output_mode.unwrap_or(OutputMode::Human)
    })
}

async fn report(
    sbom: PathBuf,
    database: String,
    output_prefix: String,
    full: bool,
) -> Result<(), CliError> {
    let db = BD::from_database_url(&database)
        .await
        .map_err(CliError::runtime)?;
    let sbom_path = sbom.to_string_lossy().into_owned();
    let bugs = db.find(&sbom_path, full).await.map_err(CliError::runtime)?;
    if bugs.is_empty() {
        println!(
            "{}",
            serde_json::json!({"generated": false, "vulnerabilities": 0})
        );
        return Ok(());
    }
    let vulnerability_count = bugs.len();
    let components = load_sbom_components(&sbom_path).map_err(CliError::runtime)?;
    get_pdf_with_components_and_source(bugs.clone(), components, Some(&sbom_path), &output_prefix)
        .map_err(CliError::runtime)?;
    get_excel(bugs.clone(), &output_prefix).map_err(CliError::runtime)?;
    get_html(bugs, &output_prefix).map_err(CliError::runtime)?;
    println!(
        "{}",
        serde_json::json!({
            "generated": true,
            "vulnerabilities": vulnerability_count,
            "pdf_path": format!("{}.pdf", output_prefix),
            "xlsx_path": format!("{}.xlsx", output_prefix),
            "html_path": format!("{}.html", output_prefix),
        })
    );
    Ok(())
}
