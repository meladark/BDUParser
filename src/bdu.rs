use log::error;
use log::info;
use serde_derive::Deserialize;
use serde_derive::Serialize;

use rayon::prelude::*;
use regex::Regex;
use std::path::PathBuf;

use calamine::{Reader, Xlsx, open_workbook};

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Элемент компонет с уязвимостью
pub struct Component {
    /// Идентификатор
    pub id: String,
    /// Наименование уязвимости
    pub name_vuln: Option<String>,
    /// Описание уязвимости
    pub desc_vuln: Option<String>,
    /// Вендор ПО
    pub vendors: Option<Vec<String>>,
    /// Название ПО
    pub name: Option<Vec<String>>,
    pub v_test: Option<Vec<String>>,
    /// Версия ПО
    pub versions: Vec<Version>,
    /// Тип ПО
    pub software_types: Option<Vec<String>>,
    pub v_platforms: Option<Vec<String>>,
    /// Наименование ОС и тип аппаратной платформы
    pub platforms: Option<Vec<Platform>>,
    /// Класс уязвимости
    pub class_vuln: Option<String>,
    /// Дата выявления
    pub date: Option<String>,
    /// CVSS 2.0
    pub cvss2: Option<String>,
    /// CVSS 3.0
    pub cvss3: Option<String>,
    /// Уровень опасности уязвимости
    pub severity: Option<String>,
    /// Возможные меры по устранению
    pub possible_fix: Option<String>,
    /// Статус уязвимости
    pub status_vuln: Option<String>,
    /// Наличие эксплойта
    pub exploit: Option<String>,
    /// Информация об устранении
    pub fix: Option<String>,
    /// Ссылки на источники
    pub source_sites: Option<Vec<String>>,
    /// Идентификаторы в других системах
    pub id_another_system: Option<Vec<String>>,
    /// Прочая информация
    pub info: Option<String>,
    /// Связь с инцидентами ИБ
    pub conn_is: Option<i32>,
    /// CWE
    pub cwe: CWE,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Version {
    pub from: Option<String>,
    pub to: Option<String>,
    pub only: Option<String>,
    pub inclusive: bool,
    pub name: String,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CWE {
    /// Описание ошибки
    pub info: Option<Vec<String>>,
    /// Тип ошибки
    pub id: Option<Vec<String>>,
}

#[derive(Default, Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Платформа, на которой актуальная ошибка
pub struct Platform {
    /// Название платформы
    pub name: Option<String>,
    /// Версия платформы
    pub version: Option<String>,
}

#[cfg(test)]
mod tests {
    use calamine::{Reader, Xlsx, open_workbook};
    use rust_xlsxwriter::Workbook;

    use super::{Version, parse_version_ranges, xlsx_parser};

    fn version(
        from: Option<&str>,
        to: Option<&str>,
        only: Option<&str>,
        inclusive: bool,
        name: &str,
    ) -> Version {
        Version {
            from: from.map(str::to_string),
            to: to.map(str::to_string),
            only: only.map(str::to_string),
            inclusive,
            name: name.to_string(),
        }
    }

    #[test]
    fn parses_all_supported_range_forms_in_source_order() {
        let input = "от 1.0.0 до 2.0.0 включительно (First), от 3 до 4 (Second), до 5 (Third), до 6 включительно (Fourth), 7.0 (Fifth)";

        assert_eq!(
            parse_version_ranges(input),
            vec![
                version(Some("1.0.0"), Some("2.0.0"), None, true, "First"),
                version(Some("3"), Some("4"), None, false, "Second"),
                version(None, Some("5"), None, false, "Third"),
                version(None, Some("6"), None, true, "Fourth"),
                version(None, None, Some("7.0"), false, "Fifth"),
            ]
        );
    }

    #[test]
    fn parses_known_bdu_records() {
        assert_eq!(
            parse_version_ranges("от 45.0.0 до 48.0.0 (Expo Software Development Kit (SDK))"),
            vec![version(
                Some("45.0.0"),
                Some("48.0.0"),
                None,
                false,
                "Expo Software Development Kit (SDK)",
            )]
        );

        assert_eq!(
            parse_version_ranges("от 10 до 10.15.2.2 (TelePresence Collaboration Endpoint (CE)), от 9 до 9.15.13.0 (TelePresence Collaboration Endpoint (CE)), до 10.15.1 (RoomOS)"),
            vec![
                version(
                    Some("10"),
                    Some("10.15.2.2"),
                    None,
                    false,
                    "TelePresence Collaboration Endpoint (CE)",
                ),
                version(
                    Some("9"),
                    Some("9.15.13.0"),
                    None,
                    false,
                    "TelePresence Collaboration Endpoint (CE)",
                ),
                version(None, Some("10.15.1"), None, false, "RoomOS"),
            ]
        );
    }

    #[test]
    fn ignores_malformed_ranges_without_reordering_valid_ranges() {
        let input = "от 1 до (Missing upper), malformed, до 2 (Valid),  (Missing name), от 3 до 4 (Also valid)";

        assert_eq!(
            parse_version_ranges(input),
            vec![
                version(None, Some("2"), None, false, "Valid"),
                version(Some("3"), Some("4"), None, false, "Also valid"),
            ]
        );
    }

    #[test]
    fn rejects_inclusive_marker_without_a_range_bound() {
        assert!(parse_version_ranges("2.0 включительно (Product)").is_empty());
    }

    #[test]
    fn xlsx_parser_preserves_source_row_order() {
        let temp_dir = tempdir::TempDir::new("bdu-order-test").unwrap();
        let path = temp_dir.path().join("input.xlsx");
        let mut source = Workbook::new();
        let worksheet = source.add_worksheet();
        for row in 0..6 {
            for column in 0..30 {
                let value = if row < 3 {
                    "header".to_string()
                } else {
                    format!("row-{row}-column-{column}")
                };
                worksheet.write_string(row, column, &value).unwrap();
            }
        }
        source.save(&path).unwrap();

        let mut workbook: Xlsx<_> = open_workbook(&path).unwrap();
        let range = workbook.worksheet_range("Sheet1").unwrap();
        let expected = (3..range.get_size().0)
            .map(|row| {
                range
                    .get_value((row.try_into().unwrap(), 0))
                    .unwrap()
                    .to_string()
            })
            .collect::<Vec<_>>();

        let actual = xlsx_parser(&path, &"Sheet1".to_string())
            .unwrap()
            .into_iter()
            .map(|component| component.id)
            .collect::<Vec<_>>();

        assert_eq!(actual, expected);
    }

    #[test]
    fn xlsx_parser_tolerates_missing_optional_cells() {
        let temp_dir = tempdir::TempDir::new("bdu-optional-cell-test").unwrap();
        let path = temp_dir.path().join("input.xlsx");
        let mut source = Workbook::new();
        let worksheet = source.add_worksheet();
        worksheet.write_string(0, 0, "id").unwrap();
        worksheet.write_string(1, 0, "name").unwrap();
        worksheet.write_string(2, 0, "description").unwrap();
        worksheet.write_string(3, 0, "BDU:2026-0001").unwrap();
        source.save(&path).unwrap();

        let parsed = std::panic::catch_unwind(|| xlsx_parser(&path, &"Sheet1".to_string()));
        assert!(parsed.is_ok(), "missing optional cells must not panic");
        let components = parsed.unwrap().unwrap();
        assert_eq!(components.len(), 1);
        assert_eq!(components[0].id, "BDU:2026-0001");
    }
}

/// Parses the comma-separated version range cells used by the BDU workbook.
pub(crate) fn parse_version_ranges(cell: &str) -> Vec<Version> {
    cell.split(", ")
        .filter_map(parse_version_range)
        .collect()
}

fn parse_version_range(value: &str) -> Option<Version> {
    let value = value.trim();
    let name_start = value.find(" (")?;
    if !value.ends_with(')') {
        return None;
    }

    let name = value[name_start + 2..value.len() - 1].trim();
    if name.is_empty() {
        return None;
    }
    let range = value[..name_start].trim();

    if let Some(bounds) = range.strip_prefix("от ") {
        let (from, to) = bounds.split_once(" до ")?;
        let inclusive = to.strip_suffix(" включительно").is_some();
        let to = to.strip_suffix(" включительно").unwrap_or(to).trim();
        let from = from.trim();
        if from.is_empty() || to.is_empty() {
            return None;
        }
        return Some(Version {
            from: Some(from.to_string()),
            to: Some(to.to_string()),
            only: None,
            inclusive,
            name: name.to_string(),
        });
    }

    if let Some(to) = range.strip_prefix("до ") {
        let inclusive = to.strip_suffix(" включительно").is_some();
        let to = to.strip_suffix(" включительно").unwrap_or(to).trim();
        if to.is_empty() {
            return None;
        }
        return Some(Version {
            from: None,
            to: Some(to.to_string()),
            only: None,
            inclusive,
            name: name.to_string(),
        });
    }

    if range.is_empty()
        || range.contains("от ")
        || range.contains("до ")
        || range.contains("включительно")
    {
        return None;
    }
    Some(Version {
        from: None,
        to: None,
        only: Some(range.to_string()),
        inclusive: false,
        name: name.to_string(),
    })
}

#[allow(dead_code)]
pub fn xlsx_parser(pt: &PathBuf, sheet_name: &String) -> Option<Vec<Component>> {
    info!("Parsing BDU XLSX sheet '{}' from {:?}", sheet_name, pt);
    let mut workbook: Xlsx<_> = match open_workbook(pt) {
        Ok(workbook) => workbook,
        Err(error) => {
            error!("Failed to open BDU XLSX file {:?}: {:?}", pt, error);
            return None;
        }
    };
    let result = workbook.worksheet_range(sheet_name);
    match result {
        Ok(range) => {
            let total_rows = range.get_size().0.saturating_sub(3);
            info!("Starting XLSX parsing: {} data rows detected", total_rows);
            let bdu_components: Vec<Component> = (3..range.get_size().0)
                .into_par_iter()
                .map(|hight| {
                    let com = Component {
                        id: range
                            .get_value((hight.try_into().unwrap(), (0).try_into().unwrap()))
                            .map(ToString::to_string).unwrap_or_default(),
                        name_vuln: {
                            let ret = Some(
                                range
                                    .get_value((hight.try_into().unwrap(), (1).try_into().unwrap()))
                                    .map(ToString::to_string).unwrap_or_default()
                            );
                            match ret {
                                Some(r) => if r != "".to_string() { Some(r) } else { None }
                                None => None,
                            }
                        },
                        desc_vuln: {
                            let ret = Some(
                                range
                                    .get_value((hight.try_into().unwrap(), (2).try_into().unwrap()))
                                    .map(ToString::to_string).unwrap_or_default()
                            );
                            match ret {
                                Some(r) => if r != "".to_string() { Some(r) } else { None }
                                None => None,
                            }
                        },
                        vendors: {
                            let ret: Option<Vec<String>> = Some(
                                range
                                    .get_value((hight.try_into().unwrap(), (3).try_into().unwrap()))
                                    .map(ToString::to_string).unwrap_or_default()
                                    .split(", ")
                                    .map(&str::to_string)
                                    .filter(|x| x != "")
                                    .collect()
                            );
                            match ret {
                                Some(r) => if r.len() > 0 { Some(r) } else { None }
                                None => None,
                            }
                        },
                        name: {
                            let ret: Option<Vec<String>> = Some(
                                range
                                    .get_value((hight.try_into().unwrap(), (4).try_into().unwrap()))
                                    .map(ToString::to_string).unwrap_or_default()
                                    .split(", ")
                                    .map(&str::to_string)
                                    .filter(|x| x != "")
                                    .collect()
                            );
                            match ret {
                                Some(r) => if r.len() > 0 { Some(r) } else { None }
                                None => None,
                            }
                        },
                        v_test: Some(
                            range
                                .get_value((hight.try_into().unwrap(), (5).try_into().unwrap()))
                                .map(ToString::to_string).unwrap_or_default()
                                .split(", ")
                                .map(&str::to_string)
                                .collect()
                        ),
                        versions: parse_version_ranges(
                            &range
                                .get_value((hight.try_into().unwrap(), (5).try_into().unwrap()))
                                .map(ToString::to_string).unwrap_or_default(),
                        ),
                        software_types: {
                            let ret: Option<Vec<String>> = Some(
                                range
                                    .get_value((hight.try_into().unwrap(), (6).try_into().unwrap()))
                                    .map(ToString::to_string).unwrap_or_default()
                                    .split(", ")
                                    .map(&str::to_string)
                                    .filter(|x| x != "")
                                    .collect()
                            );
                            match ret {
                                Some(r) => if r.len() > 0 { Some(r) } else { None }
                                None => None,
                            }
                        },
                        v_platforms: Some(
                            range
                                .get_value((hight.try_into().unwrap(), (7).try_into().unwrap()))
                                .map(ToString::to_string).unwrap_or_default()
                                .split(", ")
                                .map(&str::to_string)
                                .collect()
                        ),
                        platforms: {
                            let ret: Option<Vec<Platform>> = Some({
                                let mut ret: Vec<Platform> = Vec::new();
                                let re = Regex::new(
                                    r"^(?<name>[[[:alnum:]][[:punct:]][[:blank:]][а-яА-Яё«»№-]]*) \((?<version>[[[:alnum:]][[:blank:]][[:punct:]][а-яА-Яё«»№-]]*)\)"
                                ).unwrap();
                                for platform in range
                                    .get_value((hight.try_into().unwrap(), (7).try_into().unwrap()))
                                    .map(ToString::to_string).unwrap_or_default()
                                    .split(", ")
                                    .map(&str::to_string)
                                    .into_iter() {
                                    let Some(caps) = re.captures(&platform) else {
                                        continue;
                                    };
                                    ret.push(Platform {
                                        name: Some(
                                            caps
                                                .name("name")
                                                .map_or("", |m| m.as_str())
                                                .to_string()
                                        ),
                                        version: Some(
                                            caps
                                                .name("version")
                                                .map_or("", |m| m.as_str())
                                                .to_string()
                                        ),
                                    });
                                }
                                ret
                            });
                            match ret {
                                Some(r) => if r.len() > 0 { Some(r) } else { None }
                                None => None,
                            }
                        },
                        class_vuln: {
                            let ret = Some(
                                range
                                    .get_value((hight.try_into().unwrap(), (8).try_into().unwrap()))
                                    .map(ToString::to_string).unwrap_or_default()
                            );
                            match ret {
                                Some(r) => if r != "".to_string() { Some(r) } else { None }
                                None => None,
                            }
                        },
                        date: {
                            let ret = Some(
                                range
                                    .get_value((hight.try_into().unwrap(), (9).try_into().unwrap()))
                                    .map(ToString::to_string).unwrap_or_default()
                            );
                            match ret {
                                Some(r) => if r != "".to_string() { Some(r) } else { None }
                                None => None,
                            }
                        },
                        cvss2: {
                            let ret = Some(
                                range
                                    .get_value((
                                        hight.try_into().unwrap(),
                                        (10).try_into().unwrap(),
                                    ))
                                    .map(ToString::to_string).unwrap_or_default()
                            );
                            match ret {
                                Some(r) => if r != "".to_string() { Some(r) } else { None }
                                None => None,
                            }
                        },
                        cvss3: {
                            let ret = Some(
                                range
                                    .get_value((
                                        hight.try_into().unwrap(),
                                        (11).try_into().unwrap(),
                                    ))
                                    .map(ToString::to_string).unwrap_or_default()
                            );
                            match ret {
                                Some(r) => if r != "".to_string() { Some(r) } else { None }
                                None => None,
                            }
                        },
                        severity: {
                            let ret = Some(
                                range
                                    .get_value((
                                        hight.try_into().unwrap(),
                                        (13).try_into().unwrap(),
                                    ))
                                    .map(ToString::to_string).unwrap_or_default()
                            );
                            match ret {
                                Some(r) => if r != "".to_string() { Some(r) } else { None }
                                None => None,
                            }
                        },
                        possible_fix: {
                            let ret = Some(
                                range
                                    .get_value((
                                        hight.try_into().unwrap(),
                                        (14).try_into().unwrap(),
                                    ))
                                    .map(ToString::to_string).unwrap_or_default()
                            );
                            match ret {
                                Some(r) => if r != "".to_string() { Some(r) } else { None }
                                None => None,
                            }
                        },
                        status_vuln: {
                            let ret = Some(
                                range
                                    .get_value((
                                        hight.try_into().unwrap(),
                                        (15).try_into().unwrap(),
                                    ))
                                    .map(ToString::to_string).unwrap_or_default()
                            );
                            match ret {
                                Some(r) => if r != "".to_string() { Some(r) } else { None }
                                None => None,
                            }
                        },
                        exploit: {
                            let ret = Some(
                                range
                                    .get_value((
                                        hight.try_into().unwrap(),
                                        (16).try_into().unwrap(),
                                    ))
                                    .map(ToString::to_string).unwrap_or_default()
                            );
                            match ret {
                                Some(r) => if r != "".to_string() { Some(r) } else { None }
                                None => None,
                            }
                        },
                        fix: {
                            let ret = Some(
                                range
                                    .get_value((
                                        hight.try_into().unwrap(),
                                        (17).try_into().unwrap(),
                                    ))
                                    .map(ToString::to_string).unwrap_or_default()
                            );
                            match ret {
                                Some(r) => if r != "".to_string() { Some(r) } else { None }
                                None => None,
                            }
                        },
                        source_sites: {
                            let ret: Option<Vec<String>> = Some(
                                range
                                    .get_value((
                                        hight.try_into().unwrap(),
                                        (18).try_into().unwrap(),
                                    ))
                                    .map(ToString::to_string).unwrap_or_default()
                                    .split("\n")
                                    .map(str::to_string)
                                    .filter(|x| x != "")
                                    .collect()
                            );
                            match ret {
                                Some(r) => if r.len() > 0 { Some(r) } else { None }
                                None => None,
                            }
                        },
                        id_another_system: {
                            let ret: Option<Vec<String>> = Some(
                                range
                                    .get_value((
                                        hight.try_into().unwrap(),
                                        (19).try_into().unwrap(),
                                    ))
                                    .map(ToString::to_string).unwrap_or_default()
                                    .split(", ")
                                    .map(str::to_string)
                                    .filter(|x| x != "")
                                    .collect()
                            );
                            match ret {
                                Some(r) => if r.len() > 0 { Some(r) } else { None }
                                None => None,
                            }
                        },
                        info: {
                            let ret = Some(
                                range
                                    .get_value((
                                        hight.try_into().unwrap(),
                                        (20).try_into().unwrap(),
                                    ))
                                    .map(ToString::to_string).unwrap_or_default()
                            );
                            match ret {
                                Some(r) => if r != "".to_string() { Some(r) } else { None }
                                None => None,
                            }
                        },
                        conn_is: {
                            let result = Some(
                                range
                                    .get_value((
                                        hight.try_into().unwrap(),
                                        (21).try_into().unwrap(),
                                    ))
                                    .map(ToString::to_string).unwrap_or_default()
                            );
                            match result {
                                Some(r) => if r == "Да".to_string() { Some(1) } else { Some(0) }
                                None => None,
                            }
                        },
                        cwe: CWE {
                            info: {
                                let ret: Option<Vec<String>> = Some(
                                    range
                                        .get_value((
                                            hight.try_into().unwrap(),
                                            (28).try_into().unwrap(),
                                        ))
                                        .map(ToString::to_string).unwrap_or_default()
                                        .split(", ")
                                        .map(str::to_string)
                                        .filter(|x| x != "")
                                        .collect()
                                );
                                match ret {
                                    Some(r) => if r.len() > 0 { Some(r) } else { None }
                                    None => None,
                                }
                            },
                            id: {
                                let ret: Option<Vec<String>> = Some(
                                    range
                                        .get_value((
                                            hight.try_into().unwrap(),
                                            (29).try_into().unwrap(),
                                        ))
                                        .map(ToString::to_string).unwrap_or_default()
                                        .split(", ")
                                        .map(str::to_string)
                                        .filter(|x| x != "")
                                        .collect()
                                );
                                match ret {
                                    Some(r) => if r.len() > 0 { Some(r) } else { None }
                                    None => None,
                                }
                            },
                        },
                    };
                    com
                })
                .collect();
            info!(
                "Parsed {} BDU components from sheet '{}'",
                bdu_components.len(),
                sheet_name
            );
            Some(bdu_components)
        }
        Err(xlsx_error) => {
            error!(
                "Failed to read sheet '{}' from {:?}: {:?}",
                sheet_name, pt, xlsx_error
            );
            None
        }
    }
}
