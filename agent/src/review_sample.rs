//! Ручная проверка исходов `review-stats` (`agr:review-stats`, этап D).
//!
//! `classify` выводит исход по косвенным признакам, и «неясно» — заметная доля
//! тредов. Чтобы цифрам можно было верить, человек размечает выборку: полезно ли
//! замечание на самом деле. Здесь три шага: [`build_sample`] — стратифицированная
//! детерминированная выборка по исходам; [`render_html`] — локальная страница
//! разметки (данные никуда не уходят; исход классификатора на ней не показан,
//! чтобы не подсказывать); [`analyze`] — что человек думает о замечаниях в разрезе
//! исхода, severity, вида и модели, с доверительным интервалом Уилсона и
//! взвешиванием по размеру страт.

use std::collections::BTreeMap;

use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::store::Store;

const TEMPLATE: &str = include_str!("../assets/review_label.html");

/// Доли выборки по исходам: больше всего там, где классификатор не уверен.
const QUOTA: &[(&str, f64)] = &[
    ("unclear", 0.40),
    ("ignored", 0.35),
    ("accepted", 0.15),
    ("pending", 0.05),
    ("rejected", 0.05),
];

pub const LABELS: &[&str] = &["useful", "trivial", "wrong", "skip"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Item {
    pub id: String,
    pub project: String,
    pub mr_iid: String,
    pub url: String,
    pub file: String,
    pub line: u64,
    pub severity: String,
    pub kind: String,
    pub models: String,
    pub date: String,
    pub text: String,
    pub outcome: String,
    pub facts: Vec<String>,
    pub replies: Vec<String>,
    /// Сколько тредов этого исхода представляет одна строка выборки.
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Sample {
    pub sample_id: String,
    pub seed: String,
    pub authors: Vec<String>,
    /// Тредов в генеральной совокупности по исходам.
    pub population: BTreeMap<String, usize>,
    pub items: Vec<Item>,
}

/// Строка `review_feedback`, нужная выборке.
#[derive(Debug, Clone)]
pub struct Row {
    pub project: String,
    pub mr_iid: String,
    pub discussion_id: String,
    pub note_id: Option<i64>,
    pub mr_author: String,
    pub severity: String,
    pub kind: String,
    pub models: String,
    pub file: String,
    pub line: i64,
    pub note_ts: i64,
    pub text: String,
    pub resolved: bool,
    pub resolved_by: String,
    pub resolved_by_bot: bool,
    pub suggestion_applied: bool,
    pub line_touched: Option<bool>,
    pub replies: Vec<String>,
    pub outcome: String,
}

impl Store {
    /// Треды MR с указанными авторами за период.
    pub fn feedback_rows(&self, authors: &[String], since_ts: i64) -> Vec<Row> {
        let connection = self.connection.lock().expect("store mutex");
        let Ok(mut statement) = connection.prepare(
            "SELECT project, mr_iid, discussion_id, note_id, mr_author, severity, kind, models,
                    file, line, note_ts, text, resolved, resolved_by, resolved_by_bot,
                    suggestion_applied, line_touched, replies_text, outcome
             FROM review_feedback WHERE note_ts >= ?1 ORDER BY project, mr_iid, note_ts",
        ) else {
            return vec![];
        };
        let rows = statement.query_map(params![since_ts], |r| {
            let replies: String = r.get(17)?;
            Ok(Row {
                project: r.get(0)?,
                mr_iid: r.get(1)?,
                discussion_id: r.get(2)?,
                note_id: r.get(3)?,
                mr_author: r.get(4)?,
                severity: r.get(5)?,
                kind: r.get(6)?,
                models: r.get(7)?,
                file: r.get(8)?,
                line: r.get(9)?,
                note_ts: r.get(10)?,
                text: r.get(11)?,
                resolved: r.get(12)?,
                resolved_by: r.get(13)?,
                resolved_by_bot: r.get(14)?,
                suggestion_applied: r.get(15)?,
                line_touched: r.get(16)?,
                replies: replies
                    .split("\n---\n")
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect(),
                outcome: r.get(18)?,
            })
        });
        rows.map(|rows| {
            rows.filter_map(Result::ok)
                .filter(|row| authors.is_empty() || authors.contains(&row.mr_author))
                .collect()
        })
        .unwrap_or_default()
    }
}

fn date_of(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    // Обратный к `parse_timestamp` алгоритм гражданской даты (Говард Хиннант).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

fn facts_of(row: &Row) -> Vec<String> {
    let mut facts = Vec::new();
    facts.push(if row.resolved {
        let by = if row.resolved_by.is_empty() {
            "неизвестно кем".to_string()
        } else if row.resolved_by_bot {
            format!("{} (бот)", row.resolved_by)
        } else {
            row.resolved_by.clone()
        };
        format!("Тред закрыт: {by}")
    } else {
        "Тред не закрыт".to_string()
    });
    if row.suggestion_applied {
        facts.push("Предложение применено".into());
    }
    facts.push(match row.line_touched {
        Some(true) => "Строка менялась после заметки".into(),
        Some(false) => "Строка после заметки не менялась".into(),
        None => "Сравнить версии не удалось".into(),
    });
    facts
}

/// Выборка до `n` тредов: квоты по исходам, внутри исхода — детерминированный
/// случайный отбор по хешу `seed + ключ`; избыток квот уходит в страты, где есть
/// запас. `base_url` — адрес GitLab для ссылок на треды.
pub fn build_sample(
    rows: &[Row],
    n: usize,
    seed: &str,
    base_url: &str,
    authors: &[String],
) -> Sample {
    let mut strata: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for row in rows {
        strata.entry(row.outcome.as_str()).or_default().push(row);
    }
    let population: BTreeMap<String, usize> = strata
        .iter()
        .map(|(outcome, list)| (outcome.to_string(), list.len()))
        .collect();
    let mut quota: BTreeMap<&str, usize> = QUOTA
        .iter()
        .map(|(outcome, share)| {
            let available = strata.get(outcome).map_or(0, Vec::len);
            (
                *outcome,
                ((n as f64 * share).round() as usize).min(available),
            )
        })
        .collect();
    let mut spare = n.saturating_sub(quota.values().sum());
    for (outcome, _) in QUOTA {
        if spare == 0 {
            break;
        }
        let available = strata.get(outcome).map_or(0, Vec::len);
        let have = quota[outcome];
        let add = spare.min(available - have);
        *quota.get_mut(outcome).expect("страта из QUOTA") += add;
        spare -= add;
    }
    let mut items = Vec::new();
    for (outcome, take) in &quota {
        let Some(list) = strata.get(outcome) else {
            continue;
        };
        let mut ordered: Vec<&&Row> = list.iter().collect();
        ordered.sort_by_key(|row| {
            crate::sha256_hex(&format!(
                "{seed}|{}|{}|{}",
                row.project, row.mr_iid, row.discussion_id
            ))
        });
        let weight = if *take == 0 {
            0.0
        } else {
            list.len() as f64 / *take as f64
        };
        for row in ordered.into_iter().take(*take) {
            let id = crate::sha256_hex(&format!(
                "{}|{}|{}",
                row.project, row.mr_iid, row.discussion_id
            ))[..12]
                .to_string();
            let anchor = row
                .note_id
                .map(|id| format!("#note_{id}"))
                .unwrap_or_default();
            items.push(Item {
                id,
                project: row.project.clone(),
                mr_iid: row.mr_iid.clone(),
                url: format!(
                    "{}/{}/-/merge_requests/{}{anchor}",
                    base_url.trim_end_matches('/'),
                    row.project,
                    row.mr_iid
                ),
                file: row.file.clone(),
                line: row.line.max(0) as u64,
                severity: row.severity.clone(),
                kind: row.kind.clone(),
                models: row.models.clone(),
                date: date_of(row.note_ts),
                text: row.text.clone(),
                outcome: (*outcome).to_string(),
                facts: facts_of(row),
                replies: row.replies.clone(),
                weight,
            });
        }
    }
    // Одинаковые MR рядом: человеку проще держать контекст.
    items.sort_by(|a, b| {
        (&a.project, &a.mr_iid, &a.file, a.line).cmp(&(&b.project, &b.mr_iid, &b.file, b.line))
    });
    let sample_id = crate::sha256_hex(&format!(
        "{seed}|{}",
        items
            .iter()
            .map(|i| i.id.as_str())
            .collect::<Vec<_>>()
            .join(",")
    ))[..12]
        .to_string();
    Sample {
        sample_id,
        seed: seed.to_string(),
        authors: authors.to_vec(),
        population,
        items,
    }
}

/// Страница разметки: исход и вес в неё не попадают.
pub fn render_html(sample: &Sample) -> String {
    let items: Vec<Value> = sample
        .items
        .iter()
        .map(|item| {
            json!({"id": item.id, "project": item.project, "mr_iid": item.mr_iid,
                   "url": item.url, "file": item.file, "line": item.line,
                   "severity": item.severity, "kind": item.kind, "models": item.models,
                   "date": item.date, "text": item.text, "facts": item.facts,
                   "replies": item.replies})
        })
        .collect();
    let data = json!({"sample_id": sample.sample_id, "items": items}).to_string();
    // Внутри `<script>` последовательность `</` закрыла бы тег раньше времени.
    TEMPLATE.replacen("/*DATA*/null", &data.replace("</", "<\\/"), 1)
}

#[derive(Debug, Deserialize)]
pub struct LabelFile {
    pub sample_id: String,
    pub labels: BTreeMap<String, LabelEntry>,
}

#[derive(Debug, Deserialize)]
pub struct LabelEntry {
    pub label: String,
    #[serde(default)]
    pub note: String,
}

/// Доверительный интервал Уилсона (95%) для доли `k` из `n`.
pub fn wilson(k: usize, n: usize) -> (f64, f64) {
    if n == 0 {
        return (0.0, 1.0);
    }
    let z = 1.96_f64;
    let n = n as f64;
    let p = k as f64 / n;
    let denom = 1.0 + z * z / n;
    let centre = p + z * z / (2.0 * n);
    let margin = z * ((p * (1.0 - p) + z * z / (4.0 * n)) / n).sqrt();
    (
        ((centre - margin) / denom).max(0.0),
        ((centre + margin) / denom).min(1.0),
    )
}

#[derive(Default, Clone)]
struct Tally {
    useful: usize,
    trivial: usize,
    wrong: usize,
    weight_total: f64,
    weight_good: f64,
}

impl Tally {
    fn add(&mut self, label: &str, weight: f64) {
        match label {
            "useful" => self.useful += 1,
            "trivial" => self.trivial += 1,
            "wrong" => self.wrong += 1,
            _ => return,
        }
        self.weight_total += weight;
        if label != "wrong" {
            self.weight_good += weight;
        }
    }
    fn judged(&self) -> usize {
        self.useful + self.trivial + self.wrong
    }
    fn line(&self) -> String {
        let n = self.judged();
        let good = self.useful + self.trivial;
        let (lo, hi) = wilson(good, n);
        format!(
            "{n:>3}  по делу {:>3}  мелочь {:>3}  не по делу {:>3}  по делу или мелочь {:>3.0}% (95%: {:.0}–{:.0}%)",
            self.useful,
            self.trivial,
            self.wrong,
            if n == 0 { 0.0 } else { 100.0 * good as f64 / n as f64 },
            100.0 * lo,
            100.0 * hi,
        )
    }
}

/// Калибровка исходов классификатора по ручной разметке (`req:review-stats`):
/// доля «по делу или мелочь» внутри каждого исхода. Лежит в `meta` БД агента,
/// отчёт `review-stats report` по ней оценивает полезность срезов.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Calibration {
    pub sample_id: String,
    pub labelled: usize,
    /// исход → (полезных, оценённых)
    pub rates: BTreeMap<String, (usize, usize)>,
}

pub const CALIBRATION_KEY: &str = "review_calibration";

pub fn calibration(sample: &Sample, labels: &LabelFile) -> Calibration {
    let mut rates: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut labelled = 0;
    for item in &sample.items {
        let Some(entry) = labels.labels.get(&item.id) else {
            continue;
        };
        if !matches!(entry.label.as_str(), "useful" | "trivial" | "wrong") {
            continue;
        }
        labelled += 1;
        let rate = rates.entry(item.outcome.clone()).or_default();
        rate.1 += 1;
        if entry.label != "wrong" {
            rate.0 += 1;
        }
    }
    Calibration {
        sample_id: sample.sample_id.clone(),
        labelled,
        rates,
    }
}

/// Что человек думает о замечаниях: общая картина, срезы и список «не по делу».
pub fn analyze(sample: &Sample, labels: &LabelFile) -> Result<String, String> {
    if labels.sample_id != sample.sample_id {
        return Err(format!(
            "метки от другой выборки: {} вместо {}",
            labels.sample_id, sample.sample_id
        ));
    }
    let mut overall = Tally::default();
    let mut slices: BTreeMap<(&str, String), Tally> = BTreeMap::new();
    let (mut skipped, mut unlabelled) = (0usize, 0usize);
    let mut wrong = Vec::new();
    for item in &sample.items {
        let Some(entry) = labels.labels.get(&item.id) else {
            unlabelled += 1;
            continue;
        };
        if !LABELS.contains(&entry.label.as_str()) {
            return Err(format!("неизвестная метка {:?}", entry.label));
        }
        if entry.label == "skip" {
            skipped += 1;
            continue;
        }
        overall.add(&entry.label, item.weight);
        for (kind, value) in [
            ("исход классификатора", item.outcome.clone()),
            ("severity", item.severity.clone()),
            ("вид", item.kind.clone()),
            (
                "модель",
                if item.models.is_empty() {
                    "—".into()
                } else {
                    item.models.clone()
                },
            ),
        ] {
            slices
                .entry((kind, value))
                .or_default()
                .add(&entry.label, item.weight);
        }
        if entry.label == "wrong" {
            wrong.push((item, entry));
        }
    }
    let mut out = String::new();
    out.push_str(&format!(
        "Размечено {} из {} (не могу судить: {skipped}, без метки: {unlabelled}).\n\n",
        overall.judged(),
        sample.items.len()
    ));
    out.push_str(&format!("Всего оценено   {}\n", overall.line()));
    if overall.weight_total > 0.0 {
        out.push_str(&format!(
            "С поправкой на размеры страт по исходам классификатора: по делу или мелочь ≈ {:.0}%\n",
            100.0 * overall.weight_good / overall.weight_total
        ));
    }
    let mut current = "";
    for ((kind, value), tally) in &slices {
        if *kind != current {
            out.push_str(&format!("\nПо признаку «{kind}»\n"));
            current = kind;
        }
        out.push_str(&format!("  {value:<28} {}\n", tally.line()));
    }
    if !wrong.is_empty() {
        out.push_str("\nЗамечания «не по делу» (для правки промпта и правил)\n");
        for (item, entry) in wrong {
            let text: String = item.text.replace('\n', " ").chars().take(150).collect();
            out.push_str(&format!(
                "  [{} {}] {}:{} — {text}{}\n",
                item.severity,
                item.kind,
                item.file,
                item.line,
                if entry.note.is_empty() {
                    String::new()
                } else {
                    format!(" ← {}", entry.note)
                }
            ));
        }
    }
    out.push_str(
        "\nДоля — по размеченным, без «не могу судить». Интервал Уилсона 95% — на небольшой выборке \
         он широкий: это нормально и честнее одной цифры.\n",
    );
    Ok(out)
}

#[cfg(test)]
mod tests {
    /// `req:review-stats`: калибровка — доля полезных внутри каждого исхода.
    #[test]
    fn calibration_counts_useful_per_outcome() {
        let sample = build_sample(&rows(), 6, "s", "http://g", &["a".into()]);
        let mut labels = LabelFile {
            sample_id: sample.sample_id.clone(),
            labels: Default::default(),
        };
        for (i, item) in sample.items.iter().enumerate() {
            let label = if i % 2 == 0 { "useful" } else { "wrong" };
            labels.labels.insert(
                item.id.clone(),
                LabelEntry { label: label.into(), note: String::new() },
            );
        }
        let calibration = calibration(&sample, &labels);
        let judged: usize = calibration.rates.values().map(|r| r.1).sum();
        assert_eq!(judged, sample.items.len());
        assert_eq!(calibration.labelled, judged);
    }

    use super::*;

    fn row(id: usize, outcome: &str) -> Row {
        Row {
            project: "g/p".into(),
            mr_iid: format!("{}", id % 3),
            discussion_id: format!("d{id}"),
            note_id: Some(id as i64),
            mr_author: "petrov".into(),
            severity: "minor".into(),
            kind: "fact".into(),
            models: "glm-4.7".into(),
            file: "a.rs".into(),
            line: id as i64,
            note_ts: 1_794_465_243,
            text: format!("**MINOR** (факт) — замечание {id} </script>"),
            resolved: id % 2 == 0,
            resolved_by: "petrov".into(),
            resolved_by_bot: false,
            suggestion_applied: false,
            line_touched: Some(id % 2 == 0),
            replies: vec![],
            outcome: outcome.into(),
        }
    }

    fn rows() -> Vec<Row> {
        let mut rows = Vec::new();
        let mut id = 0;
        for (outcome, count) in [
            ("unclear", 50),
            ("ignored", 40),
            ("accepted", 20),
            ("pending", 3),
        ] {
            for _ in 0..count {
                id += 1;
                rows.push(row(id, outcome));
            }
        }
        rows
    }

    /// `agr:review-stats`: выборка держит квоты по исходам, ограничена запасом
    /// страты, воспроизводима по seed и несёт веса.
    #[test]
    fn samples_by_outcome_quotas_deterministically() {
        let authors = vec!["petrov".to_string()];
        let sample = build_sample(&rows(), 40, "s1", "http://gl/", &authors);
        let count = |outcome: &str| sample.items.iter().filter(|i| i.outcome == outcome).count();
        assert_eq!(sample.items.len(), 40);
        // Квота rejected (2) пуста — оба места уходят в «неясно».
        assert_eq!(
            (count("unclear"), count("ignored"), count("accepted")),
            (18, 14, 6)
        );
        assert_eq!(count("pending"), 2, "квота 5% от 40");
        let again = build_sample(&rows(), 40, "s1", "http://gl/", &authors);
        assert_eq!(sample, again, "тот же seed — та же выборка");
        let other = build_sample(&rows(), 40, "s2", "http://gl/", &authors);
        assert_ne!(
            sample.items.iter().map(|i| &i.id).collect::<Vec<_>>(),
            other.items.iter().map(|i| &i.id).collect::<Vec<_>>()
        );
        let unclear = sample
            .items
            .iter()
            .find(|i| i.outcome == "unclear")
            .unwrap();
        assert!((unclear.weight - 50.0 / 18.0).abs() < 1e-9);
        assert!(unclear.url.starts_with("http://gl/g/p/-/merge_requests/"));
        assert!(unclear.url.contains("#note_"));
    }

    /// Страта меньше квоты отдаёт остаток другим; пустая выборка не падает.
    #[test]
    fn redistributes_quota_a_stratum_cannot_fill() {
        let few = vec![row(1, "unclear"), row(2, "ignored"), row(3, "ignored")];
        let sample = build_sample(&few, 10, "s", "http://gl", &[]);
        assert_eq!(sample.items.len(), 3, "больше, чем есть, не берётся");
        assert!(build_sample(&[], 10, "s", "http://gl", &[])
            .items
            .is_empty());
    }

    /// Страница не показывает исход и вес и не позволяет данным закрыть `<script>`.
    #[test]
    fn the_page_hides_the_outcome_and_escapes_script_ends() {
        let sample = build_sample(&rows(), 10, "s", "http://gl", &[]);
        let html = render_html(&sample);
        assert!(!html.contains("\"outcome\""), "исход скрыт");
        assert!(!html.contains("\"weight\""), "вес скрыт");
        assert!(html.contains(&sample.sample_id));
        assert!(
            html.contains("<\\/script>"),
            "в данных `</script>` экранирован"
        );
        assert_eq!(
            html.matches("</script>").count(),
            1,
            "только закрывающий тег страницы"
        );
        assert!(!html.contains("/*DATA*/"));
    }

    #[test]
    fn wilson_interval_brackets_the_proportion() {
        let (lo, hi) = wilson(8, 10);
        assert!(lo < 0.8 && 0.8 < hi && lo > 0.4 && hi < 0.97, "{lo} {hi}");
        assert_eq!(wilson(0, 0), (0.0, 1.0));
        let (lo, hi) = wilson(0, 20);
        assert!(lo == 0.0 && hi < 0.2);
    }

    /// Анализ: доли по срезам, пропуски не считаются, чужая выборка отклоняется,
    /// «не по делу» перечислены с заметкой человека.
    #[test]
    fn analysis_reports_slices_and_rejects_foreign_labels() {
        let sample = build_sample(&rows(), 20, "s", "http://gl", &[]);
        let mut labels = BTreeMap::new();
        for (i, item) in sample.items.iter().enumerate() {
            let label = match i % 4 {
                0 => "useful",
                1 => "trivial",
                2 => "wrong",
                _ => "skip",
            };
            labels.insert(
                item.id.clone(),
                LabelEntry {
                    label: label.into(),
                    note: if label == "wrong" {
                        "надумано".into()
                    } else {
                        String::new()
                    },
                },
            );
        }
        let file = LabelFile {
            sample_id: sample.sample_id.clone(),
            labels,
        };
        let text = analyze(&sample, &file).unwrap();
        assert!(text.contains("не могу судить: 5"), "{text}");
        assert!(text.contains("исход классификатора"), "{text}");
        assert!(
            text.contains("severity") && text.contains("модель"),
            "{text}"
        );
        assert!(text.contains("← надумано"), "{text}");
        assert!(text.contains("95%"), "{text}");
        let foreign = LabelFile {
            sample_id: "другая".into(),
            labels: BTreeMap::new(),
        };
        assert!(analyze(&sample, &foreign).is_err());
        let bad = LabelFile {
            sample_id: sample.sample_id.clone(),
            labels: BTreeMap::from([(
                sample.items[0].id.clone(),
                LabelEntry {
                    label: "хм".into(),
                    note: String::new(),
                },
            )]),
        };
        assert!(analyze(&sample, &bad).is_err());
    }

    #[test]
    fn dates_are_utc_calendar_days() {
        assert_eq!(date_of(1_794_465_243), "2026-11-12");
        assert_eq!(date_of(0), "1970-01-01");
        assert_eq!(date_of(86_400 * 59), "1970-03-01");
    }
}
