use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process,
    str::FromStr,
};

use bdu_parser::{
    bd::{BD, load_sbom_components},
    cyclonedx::{BomFormat, SpecVersion, convert_bytes, parse_bytes},
    get_excel, get_html, get_pdf_with_components_and_source, get_txt,
};
use clap::{Parser, Subcommand};

#[path = "bdu/output.rs"]
mod output;
use output::{
    Artifact, OutputMode, render_report_human, render_scan_human, render_update_human,
    report_envelope, scan_envelope, update_envelope,
};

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
            output_mode,
            quiet,
        } => convert(
            input,
            output,
            input_format,
            output_format,
            output_version,
            output_mode.unwrap_or(OutputMode::Human),
            quiet,
        ),
        Commands::Update {
            database,
            output_mode,
        } => run_async(update(database, output_mode.unwrap_or(OutputMode::Human))),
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
            output_mode,
        } => run_async(report(
            sbom,
            database,
            output_prefix,
            full,
            output_mode.unwrap_or(OutputMode::Human),
        )),
    }
}

fn convert(
    input: Option<PathBuf>,
    output: Option<PathBuf>,
    input_format: Option<String>,
    output_format: Option<String>,
    output_version: Option<String>,
    output_mode: OutputMode,
    quiet: bool,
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

    let parsed = parse_bytes(&input_bytes, input_format)
        .map_err(|error| CliError::runtime(error.to_string()))?;
    let target_version = output_version.unwrap_or(parsed.spec_version);
    let result = convert_bytes(&input_bytes, input_format, output_format, output_version)
        .map_err(|error| CliError::runtime(error.to_string()))?;
    let warnings = result
        .warnings
        .into_iter()
        .map(|warning| warning.to_string())
        .collect::<Vec<_>>();
    match output {
        Some(path) => {
            fs::write(&path, result.output)
                .map_err(|error| CliError::runtime(error.to_string()))?;
            if !quiet {
                emit_convert_status(
                    output_mode,
                    &parsed,
                    output_format,
                    target_version,
                    parsed.components.len(),
                    warnings,
                    Some(path.to_string_lossy().as_ref()),
                )?;
            }
            Ok(())
        }
        None => {
            let output_bytes = result.output;
            io::stdout()
                .write_all(&output_bytes)
                .map_err(|error| CliError::runtime(error.to_string()))?;
            if !quiet {
                emit_convert_status(
                    output_mode,
                    &parsed,
                    output_format,
                    target_version,
                    parsed.components.len(),
                    warnings,
                    None,
                )?;
            }
            Ok(())
        }
    }
}

fn emit_convert_status(
    output_mode: OutputMode,
    parsed: &bdu_parser::cyclonedx::ParsedBom,
    output_format: BomFormat,
    output_version: SpecVersion,
    component_count: usize,
    warnings: Vec<String>,
    destination: Option<&str>,
) -> Result<(), CliError> {
    let envelope = output::convert_envelope(
        &parsed.format.to_string(),
        &parsed.spec_version.to_string(),
        &output_format.to_string(),
        &output_version.to_string(),
        component_count,
        warnings.clone(),
        destination,
    );
    match output_mode {
        OutputMode::Human => {
            eprint!("{}", output::render_convert_human(&envelope));
            for warning in warnings {
                eprintln!("warning: {}", warning);
            }
        }
        OutputMode::Json => eprintln!(
            "{}",
            serde_json::to_string_pretty(&envelope)
                .map_err(|error| CliError::runtime(error.to_string()))?
        ),
    }
    Ok(())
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

async fn update(database: String, output_mode: OutputMode) -> Result<(), CliError> {
    let db = BD::from_database_url(&database)
        .await
        .map_err(CliError::runtime)?;
    let stats = db.update_with_stats().await.map_err(CliError::runtime)?;
    let envelope = update_envelope(&database, stats);
    match output_mode {
        OutputMode::Json => println!(
            "{}",
            serde_json::to_string_pretty(&envelope)
                .map_err(|error| CliError::runtime(error.to_string()))?
        ),
        OutputMode::Human => print!("{}", render_update_human(&database, stats)),
    }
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
    output_mode: OutputMode,
) -> Result<(), CliError> {
    let db = BD::from_database_url(&database)
        .await
        .map_err(CliError::runtime)?;
    let sbom_path = sbom.to_string_lossy().into_owned();
    let bugs = db.find(&sbom_path, full).await.map_err(CliError::runtime)?;
    if bugs.is_empty() {
        let envelope = report_envelope(&sbom_path, &database, full, &bugs, &[]);
        emit_report_output(
            output_mode,
            &envelope,
            &sbom_path,
            &database,
            full,
            &bugs,
            &[],
        )?;
        return Ok(());
    }
    let components = load_sbom_components(&sbom_path).map_err(CliError::runtime)?;
    let mut artifacts = Vec::new();
    if let Err(error) = get_pdf_with_components_and_source(
        bugs.clone(),
        components,
        Some(&sbom_path),
        &output_prefix,
    ) {
        return Err(report_error(error, &artifacts));
    }
    artifacts.push(Artifact {
        kind: "pdf".to_string(),
        path: format!("{}.pdf", output_prefix),
    });

    if let Err(error) = get_excel(bugs.clone(), &output_prefix) {
        return Err(report_error(error, &artifacts));
    }
    artifacts.push(Artifact {
        kind: "xlsx".to_string(),
        path: format!("{}.xlsx", output_prefix),
    });

    if let Err(error) = get_html(bugs.clone(), &output_prefix) {
        return Err(report_error(error, &artifacts));
    }
    artifacts.push(Artifact {
        kind: "html".to_string(),
        path: format!("{}.html", output_prefix),
    });

    if let Err(error) = get_txt(&bugs, &output_prefix) {
        return Err(report_error(error, &artifacts));
    }
    artifacts.push(Artifact {
        kind: "txt".to_string(),
        path: format!("{}.txt", output_prefix),
    });

    let envelope = report_envelope(&sbom_path, &database, full, &bugs, &artifacts);
    emit_report_output(
        output_mode,
        &envelope,
        &sbom_path,
        &database,
        full,
        &bugs,
        &artifacts,
    )?;
    Ok(())
}

fn report_error(error: String, artifacts: &[Artifact]) -> CliError {
    let created = artifacts
        .iter()
        .map(|artifact| artifact.path.as_str())
        .collect::<Vec<_>>();
    if created.is_empty() {
        CliError::runtime(error)
    } else {
        CliError::runtime(format!(
            "{}; already created: {}",
            error,
            created.join(", ")
        ))
    }
}

fn emit_report_output(
    output_mode: OutputMode,
    envelope: &output::CliEnvelope,
    sbom: &str,
    database: &str,
    full: bool,
    bugs: &[bdu_parser::bd::Bugs],
    artifacts: &[Artifact],
) -> Result<(), CliError> {
    match output_mode {
        OutputMode::Json => println!(
            "{}",
            serde_json::to_string_pretty(envelope)
                .map_err(|error| CliError::runtime(error.to_string()))?
        ),
        OutputMode::Human => print!(
            "{}",
            render_report_human(sbom, database, full, bugs, artifacts)
        ),
    }
    Ok(())
}
