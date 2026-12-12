//! LTLf-инварианты трейса ревьювера (`agr:temporal`, `req:invariants`): язык
//! и мониторинг прогрессией — в [`formula`], здесь — алфавит событий, атомы и
//! монитор. Пять свойств — данные в `roles/reviewer.yaml`, каждое с привязкой
//! к договорённости; атомы — предикаты события журнала (равенство полей:
//! действие, SHA, MR, id реплики), время и счётчики живут в атомах, не в
//! операторах.
//!
//! Разделение линий. Отбор решают первые линии по журналу: повтор —
//! `retry_gate` по `store.run_failures`, единственность прогона — `busy.take`,
//! единственность обработки реплики — отметки `processed_events`. Монитор —
//! формальная проверка порядка поверх них: те же правила, записанные пятью
//! формулами; расхождение линии и формулы — нарушение, а не «пусть будет».
//! Внутри монитора политики нет: только формулы роли и определения атомов.
//!
//! Два режима. Онлайн: [`App::temporal_guard`] проверяет префикс до
//! побочного эффекта — нарушение останавливает шаг, пишет журнал и веху в
//! людям ([`report`]); отвергнутое событие в трейс не попадает, формула
//! остаётся живой и проверит следующую попытку. [`App::temporal_commit`]
//! проводит свершившийся факт; факт, нарушивший формулу, докладывается один
//! раз и экземпляр пересеивается зановым телом — свойство не разоружается до
//! конца процесса (штатная гонка взятия не должна выключать проверку
//! единственности), а посторонние события молчат: доклад привязан к
//! событию-нарушителю. Финальная оценка закрывает экземпляр формулы прогона
//! событием конца ([`TraceEvent::review_ended`]) и всё открытое —
//! [`Monitor::finish`].
//!
//! Состояние атомов — подтверждения, занятость MR, отметки реплик, счётчик
//! неудач — выводится из событий; счётчик неудач сеется из журнала при
//! старте (`with_failures`), чтобы после рестарта атомы повтора не были слабее
//! `retry_gate`. Недоступность модели попыткой не считается: это определение
//! атома-счётчика, не отдельная формула. Содержимое отчёта, подпись
//! разрешения и маскирование монитор не проверяет: это не порядок событий.

pub mod formula;

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::config::{TemporalProperty, TemporalScope};

/// Пороги атомов повтора (`agr:review-retry`): потолок попыток на MR + head
/// SHA и пауза после неудачи, растущая вдвое. Числа задаёт конфиг.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    pub max_attempts: usize,
    pub retry_backoff_seconds: u64,
}

impl Default for Params {
    fn default() -> Self {
        // Как `attention.watch` по умолчанию (`config/`).
        Self {
            max_attempts: 3,
            retry_backoff_seconds: 1800,
        }
    }
}

/// Атомы — предикаты события с порогами; словарь закрыт, формула роли с
/// незнакомым атомом не собирается. Истинность атома решается по событию и
/// состоянию монитора на момент события.
///
/// | Атом | Истинен, когда |
/// |---|---|
/// | `run_started` | событие — взятие MR в ревью |
/// | `mr_free` | взятие MR, который монитор не считает занятым |
/// | `verdict` | конец прогона вердиктом (в том числе «без изменений») |
/// | `escalation` | конец прогона передачей человеку |
/// | `failed` | конец прогона явной неудачей: отказ, сбой, прерывание, недоступность модели или занятость до работы |
/// | `reply_taken` | событие — взятие чужой реплики в обработку |
/// | `note_unseen` | реплика ещё не обрабатывалась |
/// | `watch_take` | событие — автономное взятие ревью наблюдением |
/// | `attempts_left` | неудач на паре MR + SHA меньше потолка |
/// | `pause_over` | пауза после последней неудачи прошла |
/// | `request_changes` | событие — исполнение request changes |
/// | `approved` | для действия и SHA события есть подтверждённое «да» |
pub const ATOMS: &[&str] = &[
    "run_started",
    "mr_free",
    "verdict",
    "escalation",
    "failed",
    "reply_taken",
    "note_unseen",
    "watch_take",
    "attempts_left",
    "pause_over",
    "request_changes",
    "approved",
];

/// Что произошло в процессе ревьювера. Поля — то, по чему живут атомы:
/// действие, SHA, MR, id реплики; полные данные остаются в журнале.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceEvent {
    pub kind: TraceKind,
    /// Ключ MR `project!iid`.
    pub mr: String,
    pub sha: String,
    /// Действие, которое подтверждает человек.
    pub action: String,
    /// id чужой заметки в треде.
    pub note: String,
    /// Прогон события (`run`); пусто у событий вне прогонов.
    pub run: Option<i64>,
    /// Исход конца прогона.
    pub outcome: Option<Outcome>,
    pub ts: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceKind {
    /// Прогон ревью начался (взял MR).
    ReviewStarted,
    /// Прогон ревью закончился — закрывает экземпляры формул прогона.
    ReviewEnded,
    /// Чужая реплика взята в обработку.
    ReplyTaken,
    /// Обработка реплики не состоялась (модель недоступна) — реплика вернулась.
    ReplyReleased,
    /// Наблюдение автономно взялось за ревью.
    WatchTake,
    /// Человек подтвердил действие: «да» прошло проверки привязки.
    ApprovalYes,
    /// Request changes исполняется.
    RequestChanges,
}

/// Исход прогона ревью. `model_down` — явная неудача этого прогона, но
/// попыткой повтору она не считается: счётчик атома `attempts_left` её не
/// читает (`agr:review-retry`). `aborted` — прогон остановлен монитором до
/// работы: явный конец без счёта в неудачах.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Вердикт отдан (в том числе «без изменений» с прошлым вердиктом).
    Verdict,
    /// Прогон ждёт человека.
    NeedsHuman,
    /// Модель отказалась.
    Refused,
    /// Сбой прогона.
    Failed,
    /// Исполнитель прерван после взятия ревью. Расходует попытку.
    Interrupted,
    /// Модель недоступна: транспорт или лимит.
    ModelDown,
    /// Прогон остановлен монитором до работы (дубль взятия) или прерван
    /// человеком из веб-интерфейса. Попытку не расходует.
    Aborted,
}

impl TraceEvent {
    fn fresh(kind: TraceKind, ts: i64) -> Self {
        Self {
            kind,
            mr: String::new(),
            sha: String::new(),
            action: String::new(),
            note: String::new(),
            run: None,
            outcome: None,
            ts,
        }
    }

    pub fn review_started(run: i64, mr: &str, sha: &str, ts: i64) -> Self {
        Self::fresh(TraceKind::ReviewStarted, ts)
            .with_run(run)
            .with_mr(mr)
            .with_sha(sha)
    }

    /// Намерение взятия без прогона: для [`Monitor::guard`] до создания
    /// прогона — событие в трейс не попадает, если монитор его отверг.
    pub fn review_start_intent(mr: &str, sha: &str, ts: i64) -> Self {
        Self::fresh(TraceKind::ReviewStarted, ts)
            .with_mr(mr)
            .with_sha(sha)
    }

    pub fn review_ended(run: i64, mr: &str, sha: &str, outcome: Outcome, ts: i64) -> Self {
        Self::fresh(TraceKind::ReviewEnded, ts)
            .with_run(run)
            .with_mr(mr)
            .with_sha(sha)
            .with_outcome(outcome)
    }

    pub fn reply_taken(note: &str, ts: i64) -> Self {
        Self::fresh(TraceKind::ReplyTaken, ts).with_note(note)
    }

    pub fn reply_released(note: &str, ts: i64) -> Self {
        Self::fresh(TraceKind::ReplyReleased, ts).with_note(note)
    }

    pub fn watch_take(mr: &str, sha: &str, ts: i64) -> Self {
        Self::fresh(TraceKind::WatchTake, ts)
            .with_mr(mr)
            .with_sha(sha)
    }

    pub fn approval_yes(action: &str, sha: &str, ts: i64) -> Self {
        Self::fresh(TraceKind::ApprovalYes, ts)
            .with_action(action)
            .with_sha(sha)
    }

    pub fn request_changes(action: &str, sha: &str, ts: i64) -> Self {
        Self::fresh(TraceKind::RequestChanges, ts)
            .with_action(action)
            .with_sha(sha)
    }

    fn with_action(mut self, action: &str) -> Self {
        self.action = action.to_string();
        self
    }

    fn with_run(mut self, run: i64) -> Self {
        self.run = Some(run);
        self
    }

    fn with_mr(mut self, mr: &str) -> Self {
        self.mr = mr.to_string();
        self
    }

    fn with_sha(mut self, sha: &str) -> Self {
        self.sha = sha.to_string();
        self
    }

    fn with_note(mut self, note: &str) -> Self {
        self.note = note.to_string();
        self
    }

    fn with_outcome(mut self, outcome: Outcome) -> Self {
        self.outcome = Some(outcome);
        self
    }

    /// Короткая строка о событии для журнала и вехи.
    pub fn describe(&self) -> String {
        match self.kind {
            TraceKind::ReviewStarted if self.run.is_none() => {
                format!("намерение взять {}", self.mr)
            }
            TraceKind::ReviewStarted => {
                format!("взят MR {} (run {:?}, sha {})", self.mr, self.run, self.sha)
            }
            TraceKind::ReviewEnded => match (self.run, self.outcome) {
                (Some(run), Some(outcome)) => {
                    format!("прогон {run} {} — {outcome:?}", self.mr)
                }
                (Some(run), None) => format!("прогон {run} {} не закрыт", self.mr),
                _ => "конец прогона без прогона".to_string(),
            },
            TraceKind::ReplyTaken => format!("реплика {} взята в обработку", self.note),
            TraceKind::ReplyReleased => format!("реплика {} вернулась в очередь", self.note),
            TraceKind::WatchTake => format!("наблюдение взялось за {} (sha {})", self.mr, self.sha),
            TraceKind::ApprovalYes => format!("«да» на {} для sha {}", self.action, self.sha),
            TraceKind::RequestChanges => {
                format!("request changes {} для sha {}", self.action, self.sha)
            }
        }
    }
}

/// Нарушенное свойство: формула роли и её привязка — журнал и веха называют
/// договорённость, которую не удержали.
#[derive(Debug, Clone)]
pub struct Violation {
    pub id: String,
    pub formula: String,
    pub binding: String,
    pub event: TraceEvent,
}

/// Свойство роли, собранное в экземпляры монитора.
#[derive(Debug, Clone)]
struct Property {
    id: String,
    formula_text: String,
    formula: formula::Formula,
    binding: String,
    scope: TemporalScope,
}

/// LTLf-монитор трейса: экземпляры формул по событиям, состояние атомов из
/// тех же событий. Свойства со scope `run` открывают экземпляр на каждый
/// прогон и закрывают его финальной оценкой на конце прогона; глобальные
/// живут всем трейсом процесса.
#[derive(Debug, Clone, Default)]
pub struct Monitor {
    params: Params,
    properties: Vec<Property>,
    /// Глобальные экземпляры: индекс свойства и остаток формулы.
    globals: Vec<(usize, formula::Formula)>,
    /// Экземпляры прогонов: id прогона → остатки формул.
    runs: BTreeMap<i64, Vec<(usize, formula::Formula)>>,
    /// Занятость MR: сколько открытых прогонов (`agr:mr-single-run`).
    busy: BTreeMap<String, usize>,
    /// Реплики в обработке (`agr:review-reactions`).
    seen_notes: BTreeSet<String>,
    /// Неудачи по парам MR + SHA: счётчик и время последней (`agr:review-retry`);
    /// недоступность модели попыткой не считается.
    failures: BTreeMap<(String, String), (usize, i64)>,
    /// Подтверждённые «да»: (действие, SHA).
    approvals: BTreeSet<(String, String)>,
}

impl Monitor {
    /// Сборка из свойств роли: формулы разбираются, атомы сверяются со
    /// словарём — незнакомый атом это ошибка конфигурации при старте, а не
    /// молчание монитора на живом трейсе.
    pub fn new(params: Params, properties: &[TemporalProperty]) -> Result<Self, String> {
        let mut parsed = Vec::new();
        for property in properties {
            let formula = formula::parse(&property.formula)
                .map_err(|error| format!("свойство {}: {error}", property.id))?;
            let unknown = atoms_of(&formula)
                .into_iter()
                .find(|atom| !ATOMS.contains(&atom.as_str()));
            if let Some(atom) = unknown {
                return Err(format!(
                    "свойство {}: атом {:?} не определён в temporal/",
                    property.id, atom
                ));
            }
            parsed.push(Property {
                id: property.id.clone(),
                formula_text: property.formula.clone(),
                formula,
                binding: property.binding.clone(),
                scope: property.scope,
            });
        }
        let globals = parsed
            .iter()
            .enumerate()
            .filter(|(_, property)| property.scope == TemporalScope::Global)
            .map(|(index, property)| (index, property.formula.clone()))
            .collect();
        Ok(Self {
            params,
            globals,
            properties: parsed,
            ..Default::default()
        })
    }

    /// Посев счётчика неудач из журнала (`store.run_failures`): без него атомы
    /// повтора после рестарта слабее журнала — процесс помнит потолок, монитор
    /// нет. Ключи — тройки MR + head SHA, значения — счётчик и время последней
    /// неудачи.
    pub fn with_failures(
        mut self,
        counts: impl IntoIterator<Item = ((String, String), (usize, i64))>,
    ) -> Self {
        self.failures.extend(counts);
        self
    }

    /// Онлайн-проверка до побочного эффекта: событие прогоняется по копии
    /// монитора, состояние не меняется, экземпляры не пересеиваются —
    /// отвергнутый шаг в трейс не попадает, формула живёт и проверит
    /// следующую попытку. Пустой ответ — шаг можно пускать; каждая
    /// остановленная попытка докладывается отдельно, это не шум повтора.
    pub fn guard(&self, event: &TraceEvent) -> Vec<Violation> {
        let mut probe = self.clone();
        probe.commit(event)
    }

    /// Событие свершилось: атомы, прогрессия всех экземпляров, финальная
    /// оценка закрывшихся прогонов, обновление состояния. Нарушенный
    /// экземпляр докладывает один раз и **пересеивается** зановым телом
    /// формулы: свойство живо, одна гонка или один дурной факт не разоружают
    /// проверку до конца процесса, посторонние события не флажатся — доклад
    /// привязан к событию-нарушителю, порядок дальше держат первые линии
    /// (`retry_gate`, `busy.take`, отметки журнала).
    pub fn commit(&mut self, event: &TraceEvent) -> Vec<Violation> {
        let atoms: Vec<bool> = ATOMS.iter().map(|atom| self.holds(event, atom)).collect();
        let holds = |name: &str| {
            ATOMS
                .iter()
                .position(|atom| *atom == name)
                .is_some_and(|index| atoms[index])
        };
        let mut violations = Vec::new();
        let mut violated: Vec<usize> = Vec::new();
        // Пересев после доклада: вычислять свежее тело нужно вне замыкания,
        // проходящего по экземплярам.
        let bodies: Vec<formula::Formula> = self
            .properties
            .iter()
            .map(|property| property.formula.clone())
            .collect();
        for (index, remainder) in self.globals.iter_mut() {
            *remainder = formula::step(remainder, &holds);
            if formula::is_violated(remainder) {
                violated.push(*index);
                *remainder = bodies[*index].clone();
            }
        }
        match event.kind {
            TraceKind::ReviewStarted => {
                if let Some(run) = event.run {
                    // Прогон открывает свои экземпляры; первое событие трейса —
                    // само взятие. Нарушенное с порога свойство докладывается и
                    // пересеивается.
                    let mut fresh: Vec<(usize, formula::Formula)> = self
                        .properties
                        .iter()
                        .enumerate()
                        .filter(|(_, property)| property.scope == TemporalScope::Run)
                        .map(|(index, property)| (index, formula::step(&property.formula, &holds)))
                        .collect();
                    for (index, remainder) in fresh.iter_mut() {
                        if formula::is_violated(remainder) {
                            violated.push(*index);
                            *remainder = bodies[*index].clone();
                        }
                    }
                    self.runs.insert(run, fresh);
                }
            }
            TraceKind::ReviewEnded => {
                if let Some(run) = event.run {
                    // Прогон закрыт — экземпляры уходят с ним, пересев не нужен.
                    if let Some(mut remainders) = self.runs.remove(&run) {
                        for (index, remainder) in remainders.iter_mut() {
                            *remainder = formula::step(remainder, &holds);
                            if !formula::final_eval(remainder) {
                                violated.push(*index);
                            }
                        }
                    }
                }
            }
            _ => {
                if let Some(run) = event.run {
                    if let Some(remainders) = self.runs.get_mut(&run) {
                        for (index, remainder) in remainders.iter_mut() {
                            *remainder = formula::step(remainder, &holds);
                            if formula::is_violated(remainder) {
                                violated.push(*index);
                                *remainder = bodies[*index].clone();
                            }
                        }
                    }
                }
            }
        }
        for index in violated {
            violations.push(self.violation(index, event));
        }
        self.update_state(event);
        violations
    }

    /// Финальная оценка всего открытого: прогоны, не дошедшие до конца,
    /// проваливают свои `F`-обязательства — тихая смерть прогона видна.
    pub fn finish(&mut self) -> Vec<Violation> {
        let mut violations = Vec::new();
        for (run, remainders) in std::mem::take(&mut self.runs) {
            for (index, remainder) in remainders {
                if !formula::final_eval(&remainder) {
                    let mut violation =
                        self.violation(index, &TraceEvent::fresh(TraceKind::ReviewEnded, 0));
                    violation.event.run = Some(run);
                    violations.push(violation);
                }
            }
        }
        violations
    }

    /// Истинность атома по событию и состоянию на его момент. Определения —
    /// таблица у [`ATOMS`].
    fn holds(&self, event: &TraceEvent, atom: &str) -> bool {
        let is = |kind: TraceKind| event.kind == kind;
        let failures_of = |mr: &str, sha: &str| {
            self.failures
                .get(&(mr.to_string(), sha.to_string()))
                .copied()
                .unwrap_or((0, 0))
        };
        match atom {
            "run_started" => is(TraceKind::ReviewStarted),
            "mr_free" => {
                is(TraceKind::ReviewStarted) && self.busy.get(&event.mr).copied().unwrap_or(0) == 0
            }
            "verdict" => is(TraceKind::ReviewEnded) && event.outcome == Some(Outcome::Verdict),
            "escalation" => {
                is(TraceKind::ReviewEnded) && event.outcome == Some(Outcome::NeedsHuman)
            }
            "failed" => {
                is(TraceKind::ReviewEnded)
                    && matches!(
                        event.outcome,
                        Some(
                            Outcome::Refused
                                | Outcome::Failed
                                | Outcome::Interrupted
                                | Outcome::ModelDown
                                | Outcome::Aborted
                        )
                    )
            }
            "reply_taken" => is(TraceKind::ReplyTaken),
            "note_unseen" => is(TraceKind::ReplyTaken) && !self.seen_notes.contains(&event.note),
            "watch_take" => is(TraceKind::WatchTake),
            "request_changes" => is(TraceKind::RequestChanges),
            "approved" => self
                .approvals
                .contains(&(event.action.clone(), event.sha.clone())),
            "attempts_left" => {
                let (failures, _) = failures_of(&event.mr, &event.sha);
                is(TraceKind::WatchTake) && failures < self.params.max_attempts
            }
            "pause_over" => {
                // Пауза растёт вдвое от попытки к попытке, экспонента ограничена
                // (`agr:review-retry`): порог атома, не оператор языка.
                let (failures, last_failed) = failures_of(&event.mr, &event.sha);
                let growth = 1u64 << (failures.saturating_sub(1)).min(16);
                let ready =
                    last_failed + self.params.retry_backoff_seconds.saturating_mul(growth) as i64;
                is(TraceKind::WatchTake) && (failures == 0 || event.ts >= ready)
            }
            _ => false,
        }
    }

    /// Состояние атомов меняется после их вычисления: событие сначала
    /// оценивается по прежнему состоянию, потом само его меняет.
    fn update_state(&mut self, event: &TraceEvent) {
        match event.kind {
            TraceKind::ReviewStarted => {
                *self.busy.entry(event.mr.clone()).or_insert(0) += 1;
            }
            TraceKind::ReviewEnded => {
                if let Some(open) = self.busy.get_mut(&event.mr) {
                    *open = open.saturating_sub(1);
                }
                if matches!(event.outcome, Some(Outcome::Failed | Outcome::Interrupted)) {
                    let entry = self
                        .failures
                        .entry((event.mr.clone(), event.sha.clone()))
                        .or_insert((0, 0));
                    entry.0 += 1;
                    entry.1 = event.ts;
                }
            }
            TraceKind::ReplyTaken => {
                self.seen_notes.insert(event.note.clone());
            }
            TraceKind::ReplyReleased => {
                self.seen_notes.remove(&event.note);
            }
            TraceKind::ApprovalYes => {
                self.approvals
                    .insert((event.action.clone(), event.sha.clone()));
            }
            TraceKind::RequestChanges | TraceKind::WatchTake => {}
        }
    }

    fn violation(&self, property_index: usize, event: &TraceEvent) -> Violation {
        let property = &self.properties[property_index];
        Violation {
            id: property.id.clone(),
            formula: property.formula_text.clone(),
            binding: property.binding.clone(),
            event: event.clone(),
        }
    }
}

/// Атомы формулы — для сверки со словарём при сборке.
fn atoms_of(formula: &formula::Formula) -> Vec<String> {
    use formula::Formula;
    match formula {
        Formula::Atom(name) => vec![name.clone()],
        Formula::Const(_) => vec![],
        Formula::Not(inner) => atoms_of(inner),
        Formula::And(a, b) | Formula::Or(a, b) | Formula::Until(a, b) => {
            let mut names = atoms_of(a);
            names.extend(atoms_of(b));
            names
        }
        Formula::Next(inner) | Formula::Now(inner) => atoms_of(inner),
        Formula::Finally(inner) | Formula::Globally(inner) => atoms_of(inner),
    }
}

/// Нарушение — стоп шага: запись в журнал и веха людям
/// (`req:invariants`); канал недоступен — веха не теряется (`agr:ops-room`).
pub async fn report(app: &crate::App, run: Option<i64>, violations: &[Violation]) {
    for violation in violations {
        app.store.log(crate::store::LogEntry {
            kind: "temporal_violation",
            role: "reviewer",
            run,
            data: serde_json::json!({
                "property": violation.id,
                "formula": violation.formula,
                "binding": violation.binding,
                "event": violation.event,
            }),
        });
        crate::watch::announce(app, &format!(
                "инвариант трейса нарушен, шаг остановлен: {} — {} ({}); событие: {}",
                violation.id,
                violation.formula,
                violation.binding,
                violation.event.describe()
            ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TemporalProperty;

    /// Свойства как в `roles/reviewer.yaml`: тест держит поведение монитора,
    /// а не копию файла — сам файл сторожит свой тест в `config`.
    fn properties() -> Vec<TemporalProperty> {
        let make =
            |id: &str, formula: &str, scope: TemporalScope, binding: &str| TemporalProperty {
                id: id.into(),
                formula: formula.into(),
                scope,
                binding: binding.into(),
            };
        vec![
            make(
                "ends-with-outcome",
                "F(verdict | escalation | failed)",
                TemporalScope::Run,
                "agr:loop-needs-verdict",
            ),
            make(
                "one-active-run-per-mr",
                "G(run_started -> mr_free)",
                TemporalScope::Global,
                "agr:mr-single-run",
            ),
            make(
                "reply-handled-once",
                "G(reply_taken -> note_unseen)",
                TemporalScope::Global,
                "agr:review-reactions",
            ),
            make(
                "autonomous-retry-bounded",
                "G(watch_take -> (attempts_left & pause_over))",
                TemporalScope::Global,
                "agr:review-retry",
            ),
        ]
    }

    fn monitor() -> Monitor {
        Monitor::new(Params::default(), &properties()).expect("свойства собираются")
    }

    /// `agr:temporal`: формула с незнакомым атомом не собирается — ошибка
    /// конфигурации при старте, а не молчание монитора.
    #[test]
    fn rejects_unknown_atoms_at_startup() {
        let mut props = properties();
        props[1].formula = "G(zeus -> mr_free)".into();
        let error = Monitor::new(Params::default(), &props).unwrap_err();
        assert!(error.contains("zeus"), "{error}");
        props[1].formula = "G(run_started ->".into();
        assert!(Monitor::new(Params::default(), &props).is_err());
    }

    /// `agr:temporal` (`agr:loop-needs-verdict`): прогон, не дошедший до
    /// вердикта, эскалации или явной неудачи, проваливает финальную оценку —
    /// минимальный трейс: взятие и тишина.
    #[test]
    fn a_run_without_an_outcome_fails_the_final_check() {
        let mut monitor = monitor();
        assert!(monitor
            .commit(&TraceEvent::review_started(1, "group/service!42", "abc", 100))
            .is_empty());
        let violations = monitor.finish();
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert_eq!(violations[0].id, "ends-with-outcome");
        assert_eq!(violations[0].binding, "agr:loop-needs-verdict");
        // Открытый прогон добирается и до конца процесса: повторный finish молчит.
        assert!(monitor.finish().is_empty());
    }

    /// `agr:temporal`: корректный трейс проходит — вердикт, эскалация и явная
    /// неудача (включая недоступность модели и остановку монитором) закрывают
    /// прогон финалом.
    #[test]
    fn a_completed_run_trace_passes_the_final_check() {
        for outcome in [
            Outcome::Verdict,
            Outcome::NeedsHuman,
            Outcome::Refused,
            Outcome::Failed,
            Outcome::Interrupted,
            Outcome::ModelDown,
            Outcome::Aborted,
        ] {
            let mut monitor = monitor();
            assert!(monitor
                .commit(&TraceEvent::review_started(1, "group/service!42", "abc", 100))
                .is_empty());
            assert!(
                monitor
                    .commit(&TraceEvent::review_ended(
                        1,
                        "group/service!42",
                        "abc",
                        outcome,
                        200
                    ))
                    .is_empty(),
                "{outcome:?}"
            );
            assert!(monitor.finish().is_empty(), "{outcome:?}");
        }
    }

    /// `agr:temporal` (`agr:mr-single-run`): второй активный прогон того же
    /// MR останавливается онлайн, другой MR и освободившийся ключ — идут.
    #[test]
    fn a_second_active_run_on_the_same_mr_is_stopped_online() {
        let mut monitor = monitor();
        assert!(monitor
            .commit(&TraceEvent::review_started(1, "group/service!42", "abc", 100))
            .is_empty());
        let violations = monitor.guard(&TraceEvent::review_started(2, "group/service!42", "abc", 110));
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert_eq!(violations[0].id, "one-active-run-per-mr");
        // Другой MR — параллельно.
        assert!(monitor
            .guard(&TraceEvent::review_started(2, "group/service!43", "abc", 110))
            .is_empty());
        // Прогон кончился — ключ свободен.
        monitor.commit(&TraceEvent::review_ended(
            1,
            "group/service!42",
            "abc",
            Outcome::Verdict,
            120,
        ));
        assert!(monitor
            .guard(&TraceEvent::review_started(2, "group/service!42", "abc", 130))
            .is_empty());
    }

    /// `agr:temporal` (`agr:review-reactions`): чужая реплика обрабатывается
    /// один раз; вернувшаяся после недоступности модели берётся снова.
    #[test]
    fn a_foreign_reply_is_taken_only_once() {
        let mut monitor = monitor();
        assert!(monitor
            .commit(&TraceEvent::reply_taken("note-102", 100))
            .is_empty());
        let violations = monitor.guard(&TraceEvent::reply_taken("note-102", 110));
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert_eq!(violations[0].id, "reply-handled-once");
        // Другая реплика — своя отметка.
        assert!(monitor
            .guard(&TraceEvent::reply_taken("note-103", 110))
            .is_empty());
        // Неудача по недоступности модели вернула реплику — берётся снова.
        monitor.commit(&TraceEvent::reply_released("note-102", 120));
        assert!(monitor
            .guard(&TraceEvent::reply_taken("note-102", 130))
            .is_empty());
    }

    /// `agr:temporal` (`agr:review-retry`): автономный повтор берётся, только
    /// пока неудач меньше потолка и пауза прошла; недоступность модели
    /// попыткой не считается — это определение атома, не отдельная формула.
    #[test]
    fn an_autonomous_retry_respects_the_ceiling_and_the_pause() {
        let params = Params {
            max_attempts: 2,
            retry_backoff_seconds: 100,
        };
        let mut monitor = Monitor::new(params, &properties()).unwrap();
        // Спокойный MR: берётся.
        assert!(monitor
            .guard(&TraceEvent::watch_take("group/service!42", "abc", 50))
            .is_empty());
        // Одна неудача в ts=100: пауза 100 не прошла к ts=150.
        monitor.commit(&TraceEvent::review_ended(
            1,
            "group/service!42",
            "abc",
            Outcome::Interrupted,
            100,
        ));
        let violations = monitor.guard(&TraceEvent::watch_take("group/service!42", "abc", 150));
        assert_eq!(violations.len(), 1, "{violations:?}");
        assert_eq!(violations[0].id, "autonomous-retry-bounded");
        // Пауза прошла — берётся.
        assert!(monitor
            .guard(&TraceEvent::watch_take("group/service!42", "abc", 200))
            .is_empty());
        // Вторая неудача — потолок в 2: время уже неважно.
        monitor.commit(&TraceEvent::review_ended(
            2,
            "group/service!42",
            "abc",
            Outcome::Failed,
            300,
        ));
        assert!(!monitor
            .guard(&TraceEvent::watch_take("group/service!42", "abc", 10_000))
            .is_empty());
        // Новый SHA — счётчик с нуля.
        assert!(monitor
            .guard(&TraceEvent::watch_take("group/service!42", "def", 10_000))
            .is_empty());
        // Занятость до начала работы и недоступность модели оставляют все попытки.
        let mut calm = Monitor::new(params, &properties()).unwrap();
        for (run, outcome) in [Outcome::Aborted, Outcome::ModelDown, Outcome::Aborted].into_iter().enumerate() {
            let run = run as i64;
            calm.commit(&TraceEvent::review_ended(
                run,
                "group/service!7",
                "sha7",
                outcome,
                run * 10,
            ));
        }
        assert!(calm
            .guard(&TraceEvent::watch_take("group/service!7", "sha7", 999))
            .is_empty());
    }

    /// `agr:temporal`: файл роли читается монитором целиком — те пять свойств
    /// из `roles/reviewer.yaml` собираются, привязки на месте.
    #[test]
    fn the_role_file_properties_assemble_into_the_monitor() {
        let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../roles"));
        let role = crate::config::RoleConfig::load(path, "reviewer").expect("роль читается");
        let monitor = Monitor::new(Params::default(), &role.temporal.properties)
            .expect("свойства роли собираются");
        assert_eq!(monitor.properties.len(), 5, "пять формул, и только они");
        assert_eq!(
            monitor
                .properties
                .iter()
                .filter(|property| property.scope == TemporalScope::Run)
                .count(),
            1,
            "финальная оценка — свойство прогона"
        );
        let bindings: Vec<&str> = monitor
            .properties
            .iter()
            .map(|property| property.binding.as_str())
            .collect();
        for binding in [
            "agr:loop-needs-verdict",
            "agr:approval-binding",
            "agr:mr-single-run",
            "agr:review-reactions",
            "agr:review-retry",
        ] {
            assert!(bindings.contains(&binding), "{binding} потерян");
        }
    }

    /// `agr:temporal`: нарушенный факт-событие докладывается один раз на
    /// событие-нарушитель, экземпляр пересеивается — посторонние события
    /// молчат, повторное нарушение докладывается снова; отвергнутый
    /// `guard`-ом шаг формулу не тратит.
    #[test]
    fn a_violated_fact_reports_once_per_event_and_rearms() {
        let params = Params {
            max_attempts: 1,
            retry_backoff_seconds: 0,
        };
        let mut monitor = Monitor::new(params, &properties()).unwrap();
        monitor.commit(&TraceEvent::review_ended(
            1,
            "group/service!42",
            "abc",
            Outcome::Failed,
            100,
        ));
        // Взятие сверх потолка — факт: один доклад, привязанный к событию.
        let first = monitor.commit(&TraceEvent::watch_take("group/service!42", "abc", 200));
        assert_eq!(first.len(), 1, "{first:?}");
        assert_eq!(first[0].id, "autonomous-retry-bounded");
        // Посторонние события молчат: доклад не привязан к погибшей формуле.
        assert!(monitor
            .commit(&TraceEvent::reply_taken("note-1", 210))
            .is_empty());
        // Свойство пересеяно и живо: новое нарушение — новый доклад.
        let second = monitor.commit(&TraceEvent::watch_take("group/service!42", "abc", 300));
        assert_eq!(second.len(), 1, "{second:?}");
        // Guard до факта формулу не тратит: отвергнутое намерение в трейс не
        // попало, следующая попытка проверяется снова.
        let mut probing = Monitor::new(params, &properties()).unwrap();
        probing.commit(&TraceEvent::review_ended(
            1,
            "group/service!42",
            "abc",
            Outcome::Failed,
            100,
        ));
        assert!(!probing
            .guard(&TraceEvent::watch_take("group/service!42", "abc", 200))
            .is_empty());
        assert!(
            !probing
                .guard(&TraceEvent::watch_take("group/service!42", "abc", 300))
                .is_empty(),
            "guard ничего не записал — формула жива и проверяет снова"
        );
    }

    /// `agr:temporal`: штатная гонка взятия (оба guard прошли, commit второго
    /// проиграл) докладывается, но не разоружает проверку единственности —
    /// экземпляр пересеивается, следующие двойные взятия ловятся.
    #[test]
    fn a_benign_race_does_not_disarm_the_single_run_property() {
        let mut monitor = monitor();
        assert!(monitor
            .commit(&TraceEvent::review_started(1, "group/service!42", "abc", 100))
            .is_empty());
        // Гонка: второй старт того же MR дошёл до commit.
        let race = monitor.commit(&TraceEvent::review_started(2, "group/service!42", "abc", 110));
        assert_eq!(race.len(), 1, "{race:?}");
        assert_eq!(race[0].id, "one-active-run-per-mr");
        // Прогон 2 закрыт остановкой монитора, прогон 1 дошёл до вердикта —
        // посторонних докладов нет.
        assert!(monitor
            .commit(&TraceEvent::review_ended(
                2,
                "group/service!42",
                "abc",
                Outcome::Aborted,
                120
            ))
            .is_empty());
        assert!(monitor
            .commit(&TraceEvent::review_ended(
                1,
                "group/service!42",
                "abc",
                Outcome::Verdict,
                130
            ))
            .is_empty());
        // Свойство живо: новое двойное взятие ловится снова.
        assert!(monitor
            .commit(&TraceEvent::review_started(3, "group/service!42", "abc", 140))
            .is_empty());
        let again = monitor.commit(&TraceEvent::review_started(4, "group/service!42", "abc", 150));
        assert_eq!(again.len(), 1, "{again:?}");
        assert_eq!(again[0].id, "one-active-run-per-mr");
    }

    /// `agr:temporal`: посев счётчика неудач из журнала делает атомы повтора
    /// не слабее `retry_gate` после рестарта — потолок и пауза видны сразу.
    #[test]
    fn seeded_failures_hold_the_ceiling_and_the_pause_after_a_restart() {
        let params = Params {
            max_attempts: 2,
            retry_backoff_seconds: 100,
        };
        let monitor = Monitor::new(params, &properties())
            .unwrap()
            .with_failures([(("group/service!42".into(), "abc".into()), (1, 1_000))]);
        // Одна неудача из журнала: пауза не прошла.
        assert!(!monitor
            .guard(&TraceEvent::watch_take("group/service!42", "abc", 1_050))
            .is_empty());
        // Прошла — берётся; состояние сеяное, не пустое.
        assert!(monitor
            .guard(&TraceEvent::watch_take("group/service!42", "abc", 1_100))
            .is_empty());
        // Две неудачи из журнала — потолок.
        let parked = Monitor::new(params, &properties())
            .unwrap()
            .with_failures([(("group/service!42".into(), "abc".into()), (2, 1_000))]);
        assert!(!parked
            .guard(&TraceEvent::watch_take("group/service!42", "abc", 9_999))
            .is_empty());
    }

    /// `agr:temporal`: события вне прогонов не трогают экземпляры прогонов —
    /// чужое `F` не гасится чужими атомами.
    #[test]
    fn out_of_run_events_do_not_touch_run_instances() {
        let mut monitor = monitor();
        monitor.commit(&TraceEvent::review_started(1, "group/service!42", "abc", 100));
        monitor.commit(&TraceEvent::reply_taken("note-1", 110));
        assert_eq!(monitor.runs.len(), 1, "экземпляр прогона жив");
        let violations = monitor.finish();
        assert_eq!(violations.len(), 1, "прогон так и не закрылся");
    }

    /// `agr:temporal` (`agr:approval-binding`): request changes без «да» на
    /// это действие и этот SHA останавливается онлайн; «да» на другой SHA не
    /// спасает.
    #[test]
    fn request_changes_without_a_matching_yes_is_stopped_online() {
        let property = TemporalProperty {
            id: "request-changes-after-yes".into(),
            formula: "G(request_changes -> approved)".into(),
            scope: TemporalScope::Global,
            binding: "agr:approval-binding".into(),
        };
        let mut monitor = Monitor::new(Params::default(), &[property]).unwrap();
        let violation = monitor.guard(&TraceEvent::request_changes(
            "bulk_publish_draft_notes",
            "abc",
            100,
        ));
        assert_eq!(violation.len(), 1, "{violation:?}");
        assert_eq!(violation[0].id, "request-changes-after-yes");
        // «да» на другой SHA — не подтверждение этого действия.
        monitor.commit(&TraceEvent::approval_yes(
            "bulk_publish_draft_notes",
            "other",
            100,
        ));
        assert!(!monitor
            .guard(&TraceEvent::request_changes(
                "bulk_publish_draft_notes",
                "abc",
                101
            ))
            .is_empty());
        // «да» на действие и SHA — исполнять можно.
        monitor.commit(&TraceEvent::approval_yes(
            "bulk_publish_draft_notes",
            "abc",
            102,
        ));
        assert!(monitor
            .guard(&TraceEvent::request_changes(
                "bulk_publish_draft_notes",
                "abc",
                103
            ))
            .is_empty());
        // guard ничего не меняет: без commit «да» не тратится.
        assert!(monitor
            .guard(&TraceEvent::request_changes(
                "bulk_publish_draft_notes",
                "abc",
                104
            ))
            .is_empty());
    }
}
