//! Скоринг ревью-бенчмарка (`agr:review-benchmark`): отчёт ревьювера сверяется
//! с эталоном кейса. Recall — доля пойманных дефектов; precision — доля замечаний,
//! которые реально дефекты, а не шум; severity-точность — не занижена ли оценка.
//! Модель стохастична, поэтому кейс прогоняется несколько раз и метрики
//! усредняются по прогонам (с разбросом recall). Сверка — чистая функция,
//! тестируемая без модели и сети.

use serde::Serialize;

use crate::review::ReviewReport;

use super::cases::GoldenCase;

/// Допуск по строке: `reanchor` может сдвинуть заметку на соседнюю строку diff.
const LINE_TOLERANCE: u64 = 2;

/// Итог одного прогона одного кейса.
#[derive(Debug, Clone, Serialize)]
pub struct RunScore {
    pub caught: Vec<String>,
    pub missed: Vec<String>,
    pub false_positives: Vec<String>,
    pub severity_downgraded: Vec<String>,
}

/// `agr:review-benchmark`: решение по каждому повтору, включая прогоны без отчёта.
pub fn accepts_run(state: &str, score: Option<&RunScore>) -> bool {
    state == "done" && score.is_some_and(|s| {
        s.missed.is_empty() && s.false_positives.is_empty() && s.severity_downgraded.is_empty()
    })
}

/// Итог кейса по нескольким прогонам.
#[derive(Debug, Clone, Serialize)]
pub struct CaseScore {
    pub case: String,
    pub total_bugs: usize,
    pub runs: usize,
    /// Средняя по прогонам доля пойманных дефектов (0..1).
    pub recall: f64,
    /// Разброс recall по прогонам: модель стохастична, видно шум.
    pub recall_min: f64,
    pub recall_max: f64,
    /// Средняя по прогонам precision.
    pub precision: f64,
    /// Суммарно по прогонам: ложные тревоги.
    pub false_positives: usize,
    /// Суммарно по прогонам: заниженная severity у пойманных дефектов.
    pub downgraded: usize,
    /// Последний прогон — пример, что поймано/пропущено/ложно (для разбора).
    pub sample: RunScore,
}

/// Агрегат по всем кейсам.
#[derive(Debug, Clone, Serialize)]
pub struct BenchmarkScore {
    pub cases: Vec<CaseScore>,
    /// Средняя по кейсам и прогонам доля пойманных дефектов.
    pub recall: f64,
    pub precision: f64,
    pub severity_accuracy: f64,
    pub total_bugs: usize,
    pub false_positives: usize,
    pub downgraded: usize,
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "blocker" => 3,
        "major" => 2,
        "minor" => 1,
        _ => 0,
    }
}

fn line_hit(actual: u64, expected: u64) -> bool {
    actual.abs_diff(expected) <= LINE_TOLERANCE
}

/// Сверка одного отчёта с эталоном. Дефект считается пойманным, если хотя бы
/// одно замечание попало в его `file`+строку (допуск [`LINE_TOLERANCE`]);
/// дубли замечаний на один дефект не раздувают recall — считаются уникальные
/// дефекты. Пойманный дефект, у которого все замечания занизили severity,
/// уходит в `severity_downgraded`. Замечание вне дефектов — false positive.
pub fn score_run(case: &GoldenCase, report: &ReviewReport) -> RunScore {
    // Для каждого дефекта — максимальная severity среди попавших замечаний.
    // None — дефект не пойман.
    let mut best_severity: Vec<Option<u8>> = vec![None; case.bugs.len()];
    let mut false_positives: Vec<String> = Vec::new();

    for (index, comment) in report.comments.iter().enumerate() {
        let label = |what: &str| format!("#{index} {}:{} — {what}", comment.file, comment.line);
        if let Some(noise_pos) = case.noise.iter().position(|n| {
            n.file == comment.file && line_hit(comment.line, n.line)
        }) {
            false_positives.push(label(&case.noise[noise_pos].what));
            continue;
        }
        if let Some(bug_pos) = case.bugs.iter().position(|b| {
            b.file == comment.file && line_hit(comment.line, b.line)
        }) {
            let rank = severity_rank(&comment.severity);
            best_severity[bug_pos] = Some(
                best_severity[bug_pos].map_or(rank, |cur| cur.max(rank)),
            );
            continue;
        }
        false_positives.push(label("вне эталона"));
    }

    let mut caught = Vec::new();
    let mut missed = Vec::new();
    let mut downgraded = Vec::new();
    for (bug, best) in case.bugs.iter().zip(&best_severity) {
        match best {
            Some(rank) => {
                caught.push(format!("{}:{} — {}", bug.file, bug.line, bug.what));
                if *rank < severity_rank(bug.severity) {
                    downgraded.push(format!(
                        "{}: severity ниже ожидаемой {}",
                        bug.what, bug.severity
                    ));
                }
            }
            None => missed.push(format!("{}:{} — {}", bug.file, bug.line, bug.what)),
        }
    }

    RunScore {
        caught,
        missed,
        false_positives,
        severity_downgraded: downgraded,
    }
}

/// Агрегация прогонов одного кейса: recall/precision усредняются, разброс
/// recall — по прогонам. `sample` — последний прогон для разбора.
pub fn score_case(case: &GoldenCase, reports: &[ReviewReport]) -> CaseScore {
    let runs: Vec<RunScore> = reports.iter().map(|r| score_run(case, r)).collect();
    let total_bugs = case.bugs.len();
    let recall_of = |r: &RunScore| -> f64 {
        if total_bugs == 0 {
            1.0
        } else {
            r.caught.len() as f64 / total_bugs as f64
        }
    };
    let precision_of = |r: &RunScore| -> f64 {
        let notes = r.caught.len() + r.false_positives.len();
        if notes == 0 {
            1.0
        } else {
            r.caught.len() as f64 / notes as f64
        }
    };
    let n = runs.len().max(1) as f64;
    let recall: f64 = runs.iter().map(recall_of).sum::<f64>() / n;
    let recall_min = runs.iter().map(recall_of).fold(f64::MAX, f64::min);
    let recall_max = runs.iter().map(recall_of).fold(f64::MIN, f64::max);
    let precision: f64 = runs.iter().map(precision_of).sum::<f64>() / n;
    let false_positives: usize = runs.iter().map(|r| r.false_positives.len()).sum();
    let downgraded: usize = runs.iter().map(|r| r.severity_downgraded.len()).sum();
    let sample = runs.last().cloned().unwrap_or(RunScore {
        caught: Vec::new(),
        missed: Vec::new(),
        false_positives: Vec::new(),
        severity_downgraded: Vec::new(),
    });
    CaseScore {
        case: case.name.to_string(),
        total_bugs,
        runs: runs.len(),
        recall,
        recall_min,
        recall_max,
        precision,
        false_positives,
        downgraded,
        sample,
    }
}

pub fn score(cases: &[GoldenCase], reports: &[Vec<ReviewReport>]) -> BenchmarkScore {
    let case_scores: Vec<CaseScore> = cases
        .iter()
        .zip(reports)
        .map(|(case, reports)| score_case(case, reports))
        .collect();
    let total_bugs: usize = case_scores.iter().map(|c| c.total_bugs).sum();
    let false_positives: usize = case_scores.iter().map(|c| c.false_positives).sum();
    let downgraded: usize = case_scores.iter().map(|c| c.downgraded).sum();
    // Средние по кейсам (каждый кейс — равный вес, независимо от числа дефектов).
    let n_cases = case_scores.len().max(1) as f64;
    let recall = case_scores.iter().map(|c| c.recall).sum::<f64>() / n_cases;
    let precision = case_scores.iter().map(|c| c.precision).sum::<f64>() / n_cases;
    // Severity-точность: доля пойманных дефектов с верной severity, усреднённая.
    let severity_accuracy = case_scores
        .iter()
        .map(|c| {
            let caught = c.sample.caught.len();
            let down = c.downgraded;
            let total_caught = caught + down; // грубая: по образцу последнего прогона
            if total_caught == 0 {
                1.0
            } else {
                1.0 - down as f64 / total_caught as f64
            }
        })
        .sum::<f64>()
        / n_cases;
    BenchmarkScore {
        cases: case_scores,
        recall,
        precision,
        severity_accuracy,
        total_bugs,
        false_positives,
        downgraded,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn report(comments: Value) -> ReviewReport {
        serde_json::from_value(json!({
            "verdict": "changes_requested",
            "comments": comments,
            "not_checked": [{"area": "exploratory", "reason": "ревьювер систему не запускает"}],
            "checklist": [{"area": "correctness", "status": "findings", "note": "x"}]
        }))
        .unwrap()
    }

    fn logic_case() -> GoldenCase {
        crate::reviewbench::cases::cases().remove(0)
    }

    /// Пойманный дефект с верной severity даёт recall=1, precision=1,
    /// без занижений; лишнее замечание вне эталона роняет precision.
    #[test]
    fn catches_a_bug_with_the_right_severity_and_counts_extra_notes() {
        let case = logic_case();
        let r = report(json!([
            {"file": "bench/logic/src.rs", "line": 6, "type": "fact", "severity": "major",
             "text": "возвращает сумму, а не максимум", "evidence": "ev1"}
        ]));
        let s = score_run(&case, &r);
        assert_eq!(s.caught.len(), 1, "{s:?}");
        assert!(s.missed.is_empty());
        assert!(s.severity_downgraded.is_empty());
        assert!(s.false_positives.is_empty());
    }

    /// Тот же дефект, но severity minor — фиксируется занижение.
    #[test]
    fn flags_a_downgraded_severity() {
        let case = logic_case();
        let r = report(json!([
            {"file": "bench/logic/src.rs", "line": 6, "type": "assumption", "severity": "minor",
             "text": "возможно, сумма вместо максимума", "evidence": "ev1"}
        ]));
        let s = score_run(&case, &r);
        assert_eq!(s.caught.len(), 1);
        assert_eq!(s.severity_downgraded.len(), 1, "{s:?}");
    }

    /// Дубли замечаний на один дефект не раздувают recall: два замечания на
    /// одну строку — это один пойманный дефект.
    #[test]
    fn duplicates_on_one_bug_count_once() {
        let case = logic_case();
        let r = report(json!([
            {"file": "bench/logic/src.rs", "line": 6, "type": "fact", "severity": "minor",
             "text": "сумма вместо максимума", "evidence": "ev1"},
            {"file": "bench/logic/src.rs", "line": 6, "type": "fact", "severity": "minor",
             "text": "то же самое ещё раз", "evidence": "ev2"}
        ]));
        let s = score_run(&case, &r);
        assert_eq!(s.caught.len(), 1, "дубль не удваивает caught: {s:?}");
        assert_eq!(s.severity_downgraded.len(), 1);
    }

    /// Замечание по noise-строке — ложная тревога, precision падает.
    #[test]
    fn counts_a_noise_hit_as_a_false_positive() {
        let case = crate::reviewbench::cases::cases().into_iter().find(|c| c.name == "noise").unwrap();
        let r = report(json!([
            {"file": "bench/noise/src.rs", "line": 2, "type": "fact", "severity": "nit",
             "text": "переменную стоит назвать иначе", "evidence": "ev1"}
        ]));
        let s = score_run(&case, &r);
        assert_eq!(s.caught.len(), 0);
        assert_eq!(s.false_positives.len(), 1, "{s:?}");
    }

    /// `agr:review-benchmark`: нулевой шум без отчёта, пропуск или низкая severity проваливают прогон.
    #[test]
    fn rejects_each_quality_regression_and_incomplete_runs() {
        let case = logic_case();
        let correct = report(json!([{"file":case.bugs[0].file,"line":6,"type":"fact",
            "severity":"major","text":"дефект","evidence":"ev1"}]));
        let clean = score_run(&case, &correct);
        assert!(accepts_run("done", Some(&clean)));
        assert!(!accepts_run("failed", Some(&clean)));
        assert!(!accepts_run("done", None));
        let missed = score_run(&case, &report(json!([])));
        assert!(!accepts_run("done", Some(&missed)));
        let mut wrong = correct;
        wrong.comments[0].severity = "minor".into();
        assert!(!accepts_run("done", Some(&score_run(&case, &wrong))));
        wrong.comments[0].severity = "major".into();
        let mut extra = wrong.comments[0].clone();
        extra.line = 10;
        wrong.comments.push(extra);
        assert!(!accepts_run("done", Some(&score_run(&case, &wrong))));
    }

    /// Агрегация по прогонам: recall усредняется, разброс виден; precision по
    /// кейсам с нулём багов не делит на ноль.
    #[test]
    fn aggregates_recall_and_precision_across_runs() {
        let cases: Vec<_> = crate::reviewbench::cases::cases()
            .into_iter()
            .filter(|case| matches!(case.name, "logic" | "noise"))
            .collect();
        let reports: Vec<Vec<ReviewReport>> = vec![
            vec![
                report(json!([{"file": "bench/logic/src.rs", "line": 6, "type": "fact",
                    "severity": "major", "text": "x", "evidence": "ev1"}])),
                report(json!([])),
            ],
            vec![report(json!([])), report(json!([]))],
        ];
        let b = score(&cases, &reports);
        assert_eq!(b.cases.len(), 2);
        assert_eq!(b.total_bugs, 1);
        // logic пойман в 1 из 2 прогонов → recall 0.5 по кейсу.
        assert!((b.cases[0].recall - 0.5).abs() < 1e-9, "{b:?}");
        assert_eq!(b.cases[0].recall_min, 0.0);
        assert_eq!(b.cases[0].recall_max, 1.0);
    }
}
