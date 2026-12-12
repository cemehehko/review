//! Итог ревью: схема, валидатор, рендеры (`agr:review-validator`,
//! `agr:review-summary`, `agr:send-lint`). Валидатор — код, и он последний:
//! факт без файла, строки и evidence из реестра отклоняет отчёт целиком,
//! прочее возвращается модели ошибкой; повтор причины или третий отказ завершает прогон.
//! Подтверждённые проверки имеют источник и попадают в сводку без severity.
//! Издатель выделяет короткий заголовок заметки в GitLab (`agr:review-publish`).
//! Имена полей не становятся ссылками из-за совпадения начала расширения.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::evidence::{LineSeen, Registry};

pub const VERDICTS: &[&str] = &[
    "approve_recommended",
    "changes_requested",
    "needs_human",
    "inconclusive",
];
pub const SEVERITIES: &[&str] = &["blocker", "major", "minor", "nit"];
pub const PREV_STATUSES: &[&str] = &["fixed", "remaining", "unclear"];

/// Рубрики проверки двухпроходного ревью (`agr:review-plan`, `req:review-plan`):
/// фиксированный набор, который модель обязана пройти в плане и в итоге.
/// `correctness` — обязательная базовая рубрика; остальные — по применимости к MR.
pub const CHECKLIST_AREAS: &[&str] = &[
    "correctness",
    "security",
    "migrations",
    "conventions",
    "tests",
];
/// Статус рубрики в итоге: нашла замечание, чисто, не проверяла.
pub const CHECKLIST_STATUSES: &[&str] = &["findings", "clean", "not_checked"];

/// Кодовая находка «секрет в добавленной строке» (`req:secrets`, решения
/// пользователя). Детектор — тот же, что маскирует текст для модели
/// (`Redactor`): он прогоняется по сырым добавленным строкам реестра. Искать
/// в реестре маркер замены нельзя: реестр хранит diff до маскирования, маркер
/// там — буквальный текст исходника (код маскировщика, тесты, доки), а настоящий
/// секрет маркером не станет (иначе ложный major на `json!("[СЕКРЕТ]")`).
/// Значение в замечание не попадает. Секретоподобная фикстура всё ещё
/// возможна, поэтому находка — major-предположение, вердикт она не поднимает.
/// Идёт в публикацию после валидатора: она от кода, а не от модели, и
/// модельного evidence у неё не бывает.
pub fn code_secret_comments(
    registry: &Registry,
    redactor: &crate::redact::Redactor,
) -> Vec<Comment> {
    registry
        .secret_lines(&|line| redactor.mask(line).replacements > 0)
        .into_iter()
        .filter(|(file, _)| !is_fixture_path(file))
        .map(|(file, line)| Comment {
            title: "В добавленной строке возможен секрет".into(),
            file,
            line,
            kind: "assumption".into(),
            severity: "major".into(),
            text: "в добавленной строке секретоподобное значение (в замечании не показано). \
                   Настоящий секрет — вынести в секрет-хранилище и ротировать; \
                   фикстура теста или пример в документации — ложное срабатывание, \
                   снимите замечание ответом"
                .into(),
            evidence: "код: детектор секретов сработал на добавленной строке".into(),
            suggestion: None,
            covered_by: None,
            subject: None, area: None,
        })
        .collect()
}

/// Путь, где секретоподобное значение — фикстура, а не утечка: тесты, образцы,
/// документация и код самих маскировщиков (`req:secrets`).
/// Именно здесь чаще всего бывали ложные срабатывания.
fn is_fixture_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    lower.ends_with(".md")
        || lower.split('/').any(|part| {
            matches!(
                part,
                "tests" | "test" | "__tests__" | "fixtures" | "testdata" | "examples" | "docs"
            )
        })
        || name == "tests.rs"
        || name.starts_with("test_")
        || name.contains("_test.")
        || name.contains(".test.")
        || name.contains("mask")
        || name.contains("redact")
        || name.contains("example")
}

/// Запрещённое письмо в тексте модели: украинские буквы и CJK (китайские,
/// японские, корейские знаки). Язык ревью — русский или English
/// (`req:review-scope`); модель на запасном маршруте срывалась на украинский и
/// китайский. Код в обратных кавычках не проверяется: он может нести
/// чужие литералы, это не язык замечания.
pub fn forbidden_script(text: &str) -> Option<&'static str> {
    let mut prose = String::with_capacity(text.len());
    let (mut in_fence, mut in_span) = (false, false);
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if rest.starts_with("```") {
            in_fence = !in_fence;
            rest = &rest[3..];
            continue;
        }
        if !in_fence && c == '`' {
            in_span = !in_span;
        } else if !in_fence && !in_span {
            prose.push(c);
        }
        rest = &rest[c.len_utf8()..];
    }
    // Апостроф между кириллическими буквами («прив'язаний», «п'ять») —
    // украинская орфография: в русском такого нет, а часть украинских фраз не
    // содержит ни одной из особых букв.
    let chars: Vec<char> = prose.chars().collect();
    let cyrillic = |c: char| matches!(c, '\u{0400}'..='\u{04FF}');
    if chars
        .windows(3)
        .any(|w| matches!(w[1], '\'' | '’' | 'ʼ' | '`') && cyrillic(w[0]) && cyrillic(w[2]))
    {
        return Some("украинские буквы");
    }
    for c in prose.chars() {
        match c {
            'і' | 'І' | 'ї' | 'Ї' | 'є' | 'Є' | 'ґ' | 'Ґ' => return Some("украинские буквы"),
            '\u{2E80}'..='\u{303F}'
            | '\u{3040}'..='\u{30FF}'
            | '\u{3100}'..='\u{312F}'
            | '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}'
            | '\u{AC00}'..='\u{D7AF}'
            | '\u{F900}'..='\u{FAFF}'
            | '\u{FF00}'..='\u{FFEF}' => return Some("китайские, японские или корейские знаки"),
            _ => {}
        }
    }
    None
}

/// Язык прозы: русский или English. Код, ссылки и обратные кавычки не считаются.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProseLanguage {
    Russian,
    English,
}

impl ProseLanguage {
    fn name(self) -> &'static str {
        match self {
            ProseLanguage::Russian => "русский",
            ProseLanguage::English => "English",
        }
    }
}

/// Язык текста по доле кириллицы среди букв; `None` — мало букв или смесь
/// (русский текст с неоформленными латинскими терминами остаётся русским:
/// порог для английского жёстче). `min_letters` отсекает короткие обрывки.
pub fn prose_language(text: &str, min_letters: usize) -> Option<ProseLanguage> {
    let (mut cyrillic, mut latin) = (0usize, 0usize);
    let (mut in_fence, mut in_span) = (false, false);
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if rest.starts_with("```") {
            in_fence = !in_fence;
            rest = &rest[3..];
            continue;
        }
        if rest.starts_with("http://") || rest.starts_with("https://") {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            rest = &rest[end..];
            continue;
        }
        if !in_fence && c == '`' {
            in_span = !in_span;
        } else if !in_fence && !in_span {
            if matches!(c, '\u{0400}'..='\u{04FF}') {
                cyrillic += 1;
            } else if c.is_ascii_alphabetic() {
                latin += 1;
            }
        }
        rest = &rest[c.len_utf8()..];
    }
    if cyrillic + latin < min_letters {
        return None;
    }
    let share = cyrillic as f64 / (cyrillic + latin) as f64;
    if share >= 0.5 {
        Some(ProseLanguage::Russian)
    } else if share < 0.3 {
        Some(ProseLanguage::English)
    } else {
        None
    }
}

/// Язык ревью по MR (`req:review-scope`): описание; нет — комментарии людей
/// в MR; нет и их — название (решение пользователя).
pub fn mr_language(title: &str, description: &str, comments: &str) -> Option<ProseLanguage> {
    prose_language(description, 30)
        .or_else(|| prose_language(comments, 30))
        .or_else(|| prose_language(title, 12))
}

/// `путь/к/файлу.расширение` с необязательным `::символ` в тексте замечания.
/// Расширение заканчивается на границе слова: message.content не файл message.c.
fn reference_pattern() -> &'static regex::Regex {
    static PATTERN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    PATTERN.get_or_init(|| {
        regex::Regex::new(
            r"(?:^|[\s`(\[])([A-Za-z0-9_][A-Za-z0-9_./-]*\.(?:rs|py|ts|tsx|js|go|java|kt|md|ya?ml|toml|json|sh|sql|hpp|cpp|proto|c|h))\b(?:::([A-Za-z_][A-Za-z0-9_]*))?",
        )
        .expect("reference regex")
    })
}

/// Скрытая метка заметки: по ней повтор после рестарта не дублирует
/// комментарии (`agr:review-publish`).
pub fn review_label(review_id: &str) -> String {
    format!("<!-- tb-review:{review_id} -->")
}

pub fn review_id_of(body: &str) -> Option<&str> {
    body.split_once("tb-review:")?
        .1
        .split_once("-->")
        .map(|(id, _)| id.trim())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewReport {
    /// Модель может опустить: MR прогона знает код и подставляет сам, поэтому
    /// отчёт «о другом MR» невозможен по построению.
    #[serde(default)]
    pub mr: Option<MrRef>,
    pub verdict: String,
    #[serde(default)]
    pub comments: Vec<Comment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confirmations: Vec<ConfirmedCheck>,
    #[serde(default)]
    pub previous_comments: Vec<PreviousComment>,
    #[serde(default)]
    pub assumptions: Vec<Assumption>,
    /// Модель может опустить: пропущенный раздел читается пустым, и валидатор
    /// отвечает готовой записью для вставки — сухая ошибка схемы съедала бы
    /// попытку исправления.
    #[serde(default)]
    pub not_checked: Vec<NotChecked>,
    #[serde(default)]
    pub questions_for_humans: Vec<Question>,
    /// Итог по рубрикам плана (`agr:review-plan`, `req:review-plan`): результат
    /// проверки каждой рубрики. Обязателен и непуст; каждая запись — рубрика из
    /// [`CHECKLIST_AREAS`]. Модель может опустить поле — валидатор вернёт
    /// готовую запись для вставки, как у `not_checked`.
    #[serde(default)]
    pub checklist: Vec<ChecklistResult>,
    /// Охват diff (`agr:review-coverage`): ставит код после прогона, модель поле не заполняет
    /// (её значение перезаписывается). В схеме отчёта есть, чтобы сохранённый отчёт читался
    /// типизированно (`reviewbench`, память ревью) при `deny_unknown_fields`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<serde_json::Value>,
}

/// Короткий результат успешной проверки для сводки (`agr:review-validator`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmedCheck {
    pub text: String,
    pub file: String,
    pub line: u64,
    pub evidence: String,
}

/// Результат проверки одной рубрики плана: что смотрела, что нашла.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChecklistResult {
    /// Рубрика из [`CHECKLIST_AREAS`].
    pub area: String,
    /// findings — есть замечание этой рубрики; clean — проверила, чисто;
    /// not_checked — не проверяла.
    pub status: String,
    /// Коротко: что смотрела и что нашла/почему не проверяла.
    pub note: String,
}

/// План двухпроходного ревью (`agr:review-plan`, `req:review-plan`): первый
/// проход — дешёвая сводка списка файлов и рубрики, второй — прицельное чтение.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewPlan {
    /// Контрагенты, поведение которых нужно проверить до вывода о текущем MR.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contract_peers: Vec<String>,
    /// Файлы по приоритету чтения: путь и почему на него смотреть.
    #[serde(default)]
    pub files: Vec<PlanFile>,
    /// Рубрики проверки с фокусом на этот MR.
    pub checklist: Vec<ChecklistItem>,
}

/// Файл в плане: путь и причина смотреть.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanFile {
    pub path: String,
    pub why: String,
}

/// Рубрика в плане: что проверять и где риск.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChecklistItem {
    /// Рубрика из [`CHECKLIST_AREAS`].
    pub area: String,
    /// Что искать в этом MR в рамках рубрики.
    pub focus: String,
    /// high | medium | low — где ожидается риск.
    pub risk: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MrRef {
    pub id: String,
    pub repo: String,
    #[serde(default)]
    pub title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Comment {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    pub file: String,
    pub line: u64,
    #[serde(rename = "type")]
    pub kind: String,
    pub severity: String,
    pub text: String,
    pub evidence: String,
    /// Предлагаемый код. Пустая строка — не «правка в ничего», а «предложения
    /// нет»: применение пустого блока ```suggestion в GitLab удаляет строку,
    /// к которой привязана заметка.
    #[serde(default, deserialize_with = "optional_nonempty")]
    pub suggestion: Option<String>,
    /// Замечание совпадает по существу с уже открытым тредом MR
    /// (`req:review-publish`): id обсуждения из списка открытых тредов в начале
    /// прогона. Новой заметкой оно не публикуется — уже стоит в MR; дубль был
    /// бы шумом (MINOR про объём MR поверх ручного замечания про
    /// changelog).
    #[serde(default)]
    pub covered_by: Option<String>,
    /// Идентификаторы кода, о которых замечание (`req:model-surface`,
    /// `agr:review-anchor`): структурный заменитель извлечения имён из прозы —
    /// по нему `reanchor` привязывает заметку к строке, а валидатор проверяет
    /// «не вызывается». Пусто/отсутствует — фолбэк на `anchor_tokens`.
    #[serde(default)]
    pub subject: Option<Vec<String>>,
    /// Рубрика, к которой относится замечание (`req:review-plan`,
    /// `agr:review-severity`): значение из [`CHECKLIST_AREAS`]. Валидатор
    /// сверяет severity с рубрикой — security-находка не бывает minor-
    /// предположением.
    #[serde(default)]
    pub area: Option<String>,
}

/// Пустое или из пробелов значение — то же, что отсутствие поля.
fn optional_nonempty<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    Ok(value.filter(|text| !text.trim().is_empty()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviousComment {
    pub discussion_id: String,
    pub status: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assumption {
    pub text: String,
    pub why_suspect: String,
    pub what_to_check: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotChecked {
    pub area: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    pub question: String,
    #[serde(default)]
    pub context_refs: Vec<String>,
    #[serde(default)]
    pub blocking: bool,
}

/// Отказ валидатора: `Fatal` — весь отчёт не принят; `Fixable` — вернуть модели
/// ошибкой, шанс исправить ещё есть.
#[derive(Debug, Clone, PartialEq)]
pub enum Rejection {
    Fatal(&'static str, String),
    Fixable(&'static str, String),
}

pub fn parse(payload: &Value) -> Result<ReviewReport, serde_json::Error> {
    serde_json::from_value(payload.clone())
}

impl ReviewReport {
    /// Некоторые модельные API принимают вызов без обязательного поля схемы.
    /// Заполняем его только в новом ответе модели, до проверки языка и сохранения.
    pub(crate) fn complete_note_titles(&mut self) {
        let comments = self.comments.iter_mut().map(|c| (&mut c.title, &c.text));
        let questions = self.questions_for_humans.iter_mut().map(|q| (&mut q.title, &q.question));
        for (title, text) in comments.chain(questions) {
            if title.trim().is_empty() {
                let first = text.trim().lines().next().unwrap_or_default();
                *title = crate::style::clip(first.split(". ").next().unwrap_or(first), 100);
            }
        }
    }

    /// Отчёт без `nit` — то, что уходит в MR заметками (`agr:review-publish`,
    /// `limits.publish_nits`). Сам отчёт, память ревью и журнал держат всё.
    pub fn without_nits(&self) -> ReviewReport {
        let mut kept = self.clone();
        kept.comments.retain(|comment| comment.severity != "nit");
        kept
    }

    /// Отчёт без минорных предположений (`limits.publish_minor_assumptions`):
    /// kind `assumption` + severity `minor`, кроме security. Факты, major/blocker
    /// и вопросы людям остаются, вердикт не меняется.
    pub fn without_minor_assumptions(&self) -> ReviewReport {
        let mut kept = self.clone();
        kept.comments.retain(|comment| {
            !(comment.kind == "assumption"
                && comment.severity == "minor"
                && comment.area.as_deref() != Some("security"))
        });
        kept
    }

    /// Тексты модели, где встретилось запрещённое письмо (`forbidden_script`):
    /// «поле — что именно». Проза: замечания, ответы по прошлым тредам,
    /// контекст, предположения, вопросы, причины в not_checked; предлагаемый
    /// код и evidence не проверяются.
    pub fn language_violations(&self) -> Vec<String> {
        let mut found = Vec::new();
        let mut check = |field: String, text: &str| {
            if let Some(what) = forbidden_script(text) {
                found.push(format!("{field}: {what}"));
            }
        };
        for (i, c) in self.comments.iter().enumerate() {
            check(format!("comments[{i}].title"), &c.title);
            check(format!("comments[{i}].text"), &c.text);
        }
        for (i, c) in self.confirmations.iter().enumerate() {
            check(format!("confirmations[{i}].text"), &c.text);
        }
        for (i, p) in self.previous_comments.iter().enumerate() {
            check(format!("previous_comments[{i}].note"), p.note.as_deref().unwrap_or(""));
        }
        for (i, a) in self.assumptions.iter().enumerate() {
            for (name, text) in [("text", &a.text), ("why_suspect", &a.why_suspect), ("what_to_check", &a.what_to_check)] {
                check(format!("assumptions[{i}].{name}"), text);
            }
        }
        for (i, n) in self.not_checked.iter().enumerate() {
            check(format!("not_checked[{i}]"), &format!("{} {}", n.area, n.reason));
        }
        for (i, q) in self.questions_for_humans.iter().enumerate() {
            check(format!("questions_for_humans[{i}].title"), &q.title);
            check(format!("questions_for_humans[{i}].question"), &q.question);
        }
        found
    }

    /// Замечания «нигде не вызывается / не используется» (`req:review-claims`),
    /// которым противоречит прочитанный код: имя встречается в вызове на другой
    /// строке того же файла. Возвращает (индекс, что нашлось); модель
    /// переписывает или снимает замечание. Ловит только тот же файл — частый
    /// случай «метод вызывается в соседнем методе класса».
    pub fn contradicted_unused_claims(&self, registry: &Registry) -> Vec<(usize, String)> {
        const PHRASES: [&str; 9] = [
            "нигде не вызыва", "не вызывается", "не используется", "нигде не используется",
            "мёртвый", "мертвый", "неиспользуем", "никто не вызывает", "never called",
        ];
        let mut found = Vec::new();
        for (index, comment) in self.comments.iter().enumerate() {
            let prose = format!("{}\n{}", comment.title, comment.text);
            let lower = prose.to_lowercase();
            if !PHRASES.iter().any(|p| lower.contains(p)) {
                continue;
            }
            let lines = registry.new_side_lines(&comment.file);
            if lines.is_empty() {
                continue;
            }
            let names = match subject_tokens(comment) {
                Some(subject) => subject,
                // Фолбэк для старых отчётов без subject: кавычки, suggestion и
                // вызов `имя(` в прозе.
                None => {
                    let mut names = anchor_tokens(comment);
                    for (at, _) in prose.match_indices('(') {
                        let word: String = prose[..at]
                            .chars()
                            .rev()
                            .take_while(|c| c.is_alphanumeric() || *c == '_')
                            .collect::<Vec<_>>()
                            .into_iter()
                            .rev()
                            .collect();
                        if word.chars().count() >= 4 && !names.contains(&word) {
                            names.push(word);
                        }
                    }
                    names
                }
            };
            'names: for name in names {
                let call = format!("{name}(");
                for (number, line) in &lines {
                    let code = line.trim_start();
                    if *number == comment.line
                        || code.starts_with("//")
                        || code.starts_with('*')
                        || !line.contains(&call)
                    {
                        continue;
                    }
                    found.push((
                        index,
                        format!("{}:{number} `{}` вызывает {name}", comment.file, code.trim_end()),
                    ));
                    break 'names;
                }
            }
        }
        found
    }

    /// Индексы замечаний рубрики security, оформленных как minor/nit-
    /// предположение (`agr:review-severity`): модель склонна занижать security-
    /// находку («возможно, задумано» вместо major) — так,
    /// например, теряется `restricted: false` у команды с SSH на staging. Валидатор
    /// возвращает их модели на переоформление: факт с evidence, снятие или
    /// вопрос человеку — но не тихое minor-предположение.
    pub fn security_downgraded(&self) -> Vec<usize> {
        self.comments
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                c.area.as_deref() == Some("security")
                    && c.kind == "assumption"
                    && matches!(c.severity.as_str(), "minor" | "nit")
            })
            .map(|(index, _)| index)
            .collect()
    }

    /// Замечания, которые сами говорят, что публиковать их не нужно: повтор открытого треда оформляется через `covered_by`.
    pub fn self_cancelling_comments(&self) -> Vec<usize> {
        const PHRASES: [&str; 5] = [
            "публиковать не нужно",
            "не нужно публиковать",
            "новой заметки",
            "не публикую",
            "дублирую",
        ];
        self.comments
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                let lower = format!("{}\n{}", c.title, c.text).to_lowercase();
                PHRASES.iter().any(|p| lower.contains(p))
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Тексты замечаний на другом языке, чем MR (`mr_language`): «поле — язык».
    /// Короткие обрывки и смешанный текст не считаются.
    pub fn language_mismatches(&self, expected: Option<ProseLanguage>) -> Vec<String> {
        let Some(expected) = expected else {
            return Vec::new();
        };
        let mut found = Vec::new();
        let mut check = |field: String, text: &str| {
            if let Some(actual) = prose_language(text, 40) {
                if actual != expected {
                    found.push(format!("{field}: {}, а MR — {}", actual.name(), expected.name()));
                }
            }
        };
        for (i, c) in self.comments.iter().enumerate() {
            check(format!("comments[{i}].title"), &c.title);
            check(format!("comments[{i}].text"), &c.text);
        }
        for (i, c) in self.confirmations.iter().enumerate() {
            check(format!("confirmations[{i}].text"), &c.text);
        }
        for (i, p) in self.previous_comments.iter().enumerate() {
            check(format!("previous_comments[{i}].note"), p.note.as_deref().unwrap_or(""));
        }
        for (i, q) in self.questions_for_humans.iter().enumerate() {
            check(format!("questions_for_humans[{i}].title"), &q.title);
            check(format!("questions_for_humans[{i}].question"), &q.question);
        }
        found
    }

    /// Ссылки на файлы и символы в тексте замечаний сверяются с прогоном
    /// (`agr:review-validator`): модель называла файлы и функции, которых нет
    /// Неподтверждённое замечание не
    /// отклоняется целиком, а
    /// понижается: предположение, не выше minor, с пометкой. Подтверждение:
    /// путь встречался в прогоне; для `файл::имя` — имя есть в файле, если
    /// прогон видел файл целиком (прочитал или это новый файл). Возвращает
    /// индексы и причины понижений для журнала и ответа модели.
    pub fn ground_references(&mut self, registry: &Registry) -> Vec<(usize, String)> {
        let mut downgraded = Vec::new();
        for (index, comment) in self.comments.iter_mut().enumerate() {
            let mut problems = Vec::new();
            let lines = std::cell::OnceCell::new();
            let prose = format!("{}\n{}", comment.title, comment.text);
            for found in reference_pattern().captures_iter(&prose) {
                let path = &found[1];
                if !registry.path_seen(path) {
                    // Журнал исполнения может существовать только на целевом хосте.
                    if found.get(2).is_none() && path.ends_with(".json") && !path.contains('/') {
                        let single = format!("'{path}'");
                        let double = format!("\"{path}\"");
                        if lines
                            .get_or_init(|| registry.new_side_lines(&comment.file))
                            .iter()
                            .any(|(_, line)| line.contains(&single) || line.contains(&double))
                        {
                            continue;
                        }
                    }
                    let why = format!("файл `{path}` не встречался в прогоне");
                    if !problems.contains(&why) {
                        problems.push(why);
                    }
                    continue;
                }
                if let Some(symbol) = found.get(2).map(|m| m.as_str()) {
                    if registry
                        .complete_text(path)
                        .is_some_and(|text| !text.contains(symbol))
                    {
                        problems.push(format!("`{symbol}` нет в файле `{path}`"));
                    }
                }
            }
            if problems.is_empty() {
                continue;
            }
            comment.kind = "assumption".into();
            if matches!(comment.severity.as_str(), "blocker" | "major") {
                comment.severity = "minor".into();
            }
            comment.text.push_str(&format!(
                "\n\n⚠ Ссылка не подтверждена артефактами прогона: {}.",
                problems.join("; ")
            ));
            downgraded.push((index, problems.join("; ")));
        }
        downgraded
    }

    /// Утверждения `fact` проверяются по прочитанному ([`crate::fact_grounding`]):
    /// названные идентификаторы и утверждение о типе поля — одной функцией с двумя
    /// выходами. Замечание, чья попытка возврата ещё не потрачена (`first_attempt`
    /// получает ключ замечания и отвечает, можно ли его вернуть), попадает в
    /// `returned`, и тогда ничего не меняется: отчёт уходит модели целиком. Иначе
    /// замечание понижается как в [`Self::ground_references`]: предположение,
    /// `blocker`/`major` режутся до `minor`, в текст добавляется причина.
    pub fn ground_facts(
        &mut self,
        texts: &crate::fact_grounding::Texts,
        first_attempt: &mut dyn FnMut(&str) -> bool,
    ) -> FactGrounding {
        let mut outcome = FactGrounding::default();
        let mut failing = Vec::new();
        for (index, comment) in self.comments.iter().enumerate() {
            if comment.kind != "fact" {
                continue;
            }
            let subject = comment.subject.clone().unwrap_or_default();
            let assessment = crate::fact_grounding::assess(&comment.file, &comment.title, &comment.text, &subject, texts);
            if let Some(why) = assessment.skipped {
                outcome.skipped.push((index, why));
            }
            if !assessment.reasons.is_empty() {
                failing.push((index, assessment.reasons.join("; ")));
            }
        }
        for (index, why) in &failing {
            let comment = &self.comments[*index];
            if first_attempt(&crate::fact_grounding::comment_key(&comment.file, &comment.text)) {
                outcome.returned.push((*index, why.clone()));
            }
        }
        if !outcome.returned.is_empty() {
            return outcome;
        }
        for (index, why) in failing {
            let comment = &mut self.comments[index];
            comment.kind = "assumption".into();
            if matches!(comment.severity.as_str(), "blocker" | "major") {
                comment.severity = "minor".into();
            }
            comment.text.push_str(&format!("\n\n⚠ Утверждение не подтверждено прочитанным в прогоне: {why}."));
            outcome.downgraded.push((index, why));
        }
        outcome
    }

    /// После понижений `changes_requested` может остаться без факта
    /// `blocker`/`major`: валидатор отверг бы такой отчёт (`changes_without_fact`),
    /// два отказа с одной причиной рвут прогон. Понижение — решение кода, а не
    /// ошибка модели, поэтому вердикт становится `needs_human` с вопросом про
    /// непроверенное утверждение. Возвращает `true`, если вердикт изменён.
    pub fn settle_verdict_after_downgrade(&mut self, downgraded: &[usize]) -> bool {
        let has_fact = self.comments.iter().any(|c| c.kind == "fact" && matches!(c.severity.as_str(), "blocker" | "major"));
        if downgraded.is_empty() || self.verdict != "changes_requested" || has_fact {
            return false;
        }
        self.verdict = "needs_human".into();
        for index in downgraded {
            let c = &self.comments[*index];
            self.questions_for_humans.push(Question {
                title: format!("Не подтверждено: {}:{}", c.file, c.line),
                question: format!(
                    "Замечание {}:{} понижено до предположения: названное в нём не подтверждено прочитанным кодом. \
                     Проверьте вручную: {}",
                    c.file, c.line, c.title
                ),
                context_refs: vec![],
                blocking: false,
            });
        }
        true
    }

    /// Самопроверка правок (`agr:review-suggestion-verify`): модель предлагает
    /// код, но часто это «чушь». Код строит для каждого suggestion «применённый»
    /// вид — якорная строка заменена на текст правки в контексте соседних строк
    /// (из [`Registry::new_side_lines`], только видимое прогону) — и сверяет
    /// идентификаторы правки с прочитанным файлом. Возвращает (индекс, применённый
    /// фрагмент, имена, которых нет в файле). Показывается модели для оценки —
    /// это чтение, ничего не исполняется и не компилируется.
    pub fn suggestion_checks(&self, registry: &Registry) -> Vec<(usize, String, Vec<String>)> {
        let mut checks = Vec::new();
        for (index, comment) in self.comments.iter().enumerate() {
            let Some(suggestion) = comment.suggestion.as_deref() else {
                continue;
            };
            if suggestion.trim().is_empty() {
                continue;
            }
            // Применённый вид: контекст до/после, якорная строка заменена правкой.
            let lines = registry.new_side_lines(&comment.file);
            let mut applied = String::new();
            if let Some(pos) = lines.iter().position(|(n, _)| *n == comment.line) {
                let start = pos.saturating_sub(2);
                let end = (pos + 3).min(lines.len());
                for (number, text) in &lines[start..end] {
                    if *number == comment.line {
                        applied.push_str(&format!("- {number}: {text}\n"));
                        for extra in suggestion.lines() {
                            applied.push_str(&format!("+ {number}: {extra}\n"));
                        }
                    } else {
                        applied.push_str(&format!("  {number}: {text}\n"));
                    }
                }
            }
            // Детерминированная сверка: идентификаторы правки, которых нет в
            // прочитанном файле целиком. Ловит «вызов fooBar()» с несуществующим
            // fooBar. Только когда файл прочитан целиком — на частичном hunk
            // локальная переменная с верхней строки дала бы ложный сигнал.
            let mut unresolved = Vec::new();
            if let Some(full) = registry.complete_text(&comment.file) {
                for name in identifiers(suggestion) {
                    if !full.contains(&name) && !unresolved.contains(&name) {
                        unresolved.push(name);
                    }
                }
            }
            checks.push((index, applied, unresolved));
        }
        checks
    }
}

/// Итог [`ReviewReport::ground_facts`].
#[derive(Debug, Default)]
pub struct FactGrounding {
    /// Замечания, возвращённые модели (одна попытка на замечание): индекс и причина.
    pub returned: Vec<(usize, String)>,
    /// Замечания, понижённые до предположения.
    pub downgraded: Vec<(usize, String)>,
    /// Проверка 2б пропущена: индекс и причина (файл не C/C++).
    pub skipped: Vec<(usize, String)>,
}

/// Идентификаторы из текста: слова из букв, цифр и `_` длиной от 4 знаков.
fn identifiers(text: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for word in text.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
        if word.chars().count() >= 4 && !found.iter().any(|w| w == word) {
            found.push(word.to_string());
        }
    }
    found
}

/// Что замечание называет в коде: идентификаторы из фрагментов в обратных
/// кавычках и из первой строки предлагаемого кода. Фолбэк для отчётов без
/// структурного поля `subject`.
fn anchor_tokens(comment: &Comment) -> Vec<String> {
    let mut spans = String::new();
    for (index, part) in comment.text.split('`').enumerate() {
        if index % 2 == 1 {
            spans.push_str(part);
            spans.push(' ');
        }
    }
    if let Some(suggestion) = &comment.suggestion {
        spans.push_str(suggestion.lines().next().unwrap_or_default());
    }
    identifiers(&spans)
}

/// Идентификаторы замечания, названные моделью структурно (`subject`);
/// пусто или отсутствует — `None`, извлечение из прозы остаётся фолбэком
/// (`req:model-surface`, `agr:review-anchor`).
fn subject_tokens(comment: &Comment) -> Option<Vec<String>> {
    match &comment.subject {
        Some(subject) if !subject.is_empty() => Some(subject.clone()),
        _ => None,
    }
}

impl ReviewReport {
    /// Привязка замечания к тексту (`agr:review-anchor`). Номер строки модель
    /// называет по памяти и ошибается (идентификатор на одной строке, а
    /// замечание встаёт на другую, и предложенная правка заменила бы чужую строку;
    /// показан не тот контекст). Если замечание
    /// называет идентификаторы, а в его строке их нет, но другая строка этого
    /// файла (видимая прогону) называет, замечание переезжает на неё. Ничья —
    /// ближайшая к названной. Возвращает (индекс, было, стало) для журнала.
    pub fn reanchor(&mut self, registry: &Registry) -> Vec<(usize, u64, u64)> {
        let mut moved = Vec::new();
        for (index, comment) in self.comments.iter_mut().enumerate() {
            if comment.file.is_empty() || comment.line == 0 {
                continue;
            }
            let tokens = subject_tokens(comment).unwrap_or_else(|| anchor_tokens(comment));
            if tokens.is_empty() {
                continue;
            }
            let source = registry.get(evidence_id(&comment.evidence));
            if source.is_some_and(|item| item.payload["review_head_file"] == false) { continue; }
            let mut lines = registry.new_side_lines(&comment.file);
            if let Some(item) = source.filter(|item| item.payload.get("start_line").is_some()) {
                lines.retain(|(n, _)| item.file_location(&comment.file, *n) == LineSeen::InFile);
            }
            let score = |text: &str| tokens.iter().filter(|t| text.contains(t.as_str())).count();
            let current = lines
                .iter()
                .find(|(number, _)| *number == comment.line)
                .map(|(_, text)| score(text))
                .unwrap_or(0);
            let best = lines
                .iter()
                .map(|(number, text)| (score(text), *number))
                .filter(|(points, _)| *points > 0)
                .max_by_key(|(points, number)| (*points, std::cmp::Reverse(number.abs_diff(comment.line))));
            let Some((points, number)) = best else { continue };
            if points > current && (current == 0 || points >= current + 2) && number != comment.line {
                moved.push((index, comment.line, number));
                comment.line = number;
            }
        }
        moved
    }

    /// Правила `req:review-verdict`, `req:not-checked`, `req:evidence`.
    /// `mr_expected` — MR этого прогона: отчёт о другом MR не принимается.
    /// `own_open` — открытые треды с заметкой от аккаунта ревьювера
    /// (`req:review-publish`): каждый должен получить статус в
    /// `previous_comments`, промолчать модель не может. `open_threads` — все
    /// открытые треды MR (свои и чужие): `covered_by` замечания обязан
    /// ссылаться на один из них.
    pub fn validate(
        &self,
        registry: &Registry,
        mr_expected: &MrRef,
        own_open: &[String],
        open_threads: &[String],
    ) -> Result<(), Vec<Rejection>> {
        let mut errors = Vec::new();
        let fatal = |errors: &mut Vec<Rejection>, reason, message: String| {
            errors.push(Rejection::Fatal(reason, message))
        };

        if !VERDICTS.contains(&self.verdict.as_str()) {
            errors.push(Rejection::Fixable(
                "invalid_verdict",
                format!("verdict {:?} не из списка {VERDICTS:?}", self.verdict),
            ));
        }
        if let Some(mr) = &self.mr {
            if mr.id != mr_expected.id || mr.repo != mr_expected.repo {
                fatal(
                    &mut errors,
                    "wrong_mr",
                    format!(
                        "отчёт про {} {}, а прогон — про {} {}",
                        mr.repo, mr.id, mr_expected.repo, mr_expected.id
                    ),
                );
            }
        }

        let mut blocker_or_major_facts = 0usize;
        for (index, comment) in self.comments.iter().enumerate() {
            let name = format!("comments[{index}]");
            if !SEVERITIES.contains(&comment.severity.as_str()) {
                errors.push(Rejection::Fixable(
                    "invalid_severity",
                    format!("{name}: severity {:?} не из списка", comment.severity),
                ));
            }
            let is_fact = comment.kind == "fact";
            if comment.kind != "fact" && comment.kind != "assumption" {
                errors.push(Rejection::Fixable(
                    "invalid_comment_type",
                    format!("{name}: type должен быть fact или assumption"),
                ));
            }
            // `covered_by` — заявление «это уже стоит в открытом треде»: ссылка
            // на закрытый или чужой MR — отказ, издатель такое замечание
            // пропускает, не публикуя.
            if let Some(id) = &comment.covered_by {
                if !open_threads.contains(id) {
                    errors.push(Rejection::Fixable(
                        "invalid_covered_by",
                        format!(
                            "{name}: covered_by {id:?} — не открытый тред этого MR; \
                         возьми id из списка открытых тредов в начале прогона \
                         или опусти поле"
                        ),
                    ));
                }
            }
            if concludes_check_passed(&comment.text) {
                errors.push(Rejection::Fixable("confirmation_as_finding", format!(
                    "{name}: для успешной проверки перенеси file, line, evidence и краткий итог в confirmations. Если есть самостоятельный дефект, оставь в comments его условие и последствие."
                )));
            }
            if is_fact {
                if let Err(error) = validate_fact_location(
                    registry, &name, &comment.evidence, &comment.file, comment.line,
                ) {
                    errors.push(error);
                }
                if comment.severity == "blocker" || comment.severity == "major" {
                    blocker_or_major_facts += 1;
                }
            }
        }

        for (index, check) in self.confirmations.iter().enumerate() {
            let name = format!("confirmations[{index}]");
            if check.text.trim().is_empty() {
                errors.push(Rejection::Fixable("empty_confirmation", format!("{name}: укажи результат проверки")));
            }
            if let Err(error) = validate_fact_location(
                registry, &name, &check.evidence, &check.file, check.line,
            ) {
                errors.push(error);
            }
        }

        if self.not_checked.is_empty() {
            errors.push(Rejection::Fixable("missing_not_checked",
                "not_checked пуст: добавь {\"area\": \"exploratory в запущенной системе\", \"reason\": \"ревьювер систему не запускает\"} — бот не запускает систему".into(),
            ));
        } else if !self.not_checked.iter().any(mentions_exploratory) {
            errors.push(Rejection::Fixable("missing_exploratory",
                "not_checked: нужна запись про exploratory в запущенной системе (ревьювер её не запускает) — добавь {\"area\": \"exploratory в запущенной системе\", \"reason\": \"ревьювер систему не запускает\"} или эквивалент про исследовательское тестирование".into(),
            ));
        }

        // `agr:review-plan`: итог по рубрикам плана обязателен и непуст.
        // Рубрики — фиксированный набор [`CHECKLIST_AREAS`], correctness —
        // базовая обязательная: замечание-факт про поведение обязано попасть
        // в неё, иначе severity/вердикт не согласуются с проверкой.
        if self.checklist.is_empty() {
            errors.push(Rejection::Fixable(
                "empty_checklist",
                "checklist пуст: перечисли итог по рубрикам плана — минимум \
                 {\"area\": \"correctness\", \"status\": \"findings|clean|not_checked\", \
                 \"note\": \"что смотрела и что нашла\"}; рубрики: correctness, security, \
                 migrations, conventions, tests"
                    .into(),
            ));
        } else {
            for (index, item) in self.checklist.iter().enumerate() {
                if !CHECKLIST_AREAS.contains(&item.area.as_str()) {
                    errors.push(Rejection::Fixable(
                        "invalid_checklist_area",
                        format!(
                            "checklist[{index}]: area {:?} не из списка {CHECKLIST_AREAS:?}",
                            item.area
                        ),
                    ));
                }
                if !CHECKLIST_STATUSES.contains(&item.status.as_str()) {
                    errors.push(Rejection::Fixable(
                        "invalid_checklist_status",
                        format!(
                            "checklist[{index}]: status {:?} не из списка {CHECKLIST_STATUSES:?}",
                            item.status
                        ),
                    ));
                }
            }
            if !self.checklist.iter().any(|item| item.area == "correctness") {
                errors.push(Rejection::Fixable(
                    "missing_correctness",
                    "checklist: нужна рубрика correctness (базовая проверка поведения) — \
                     добавь {\"area\": \"correctness\", ...}"
                        .into(),
                ));
            }
        }

        for (index, previous) in self.previous_comments.iter().enumerate() {
            if !PREV_STATUSES.contains(&previous.status.as_str()) {
                errors.push(Rejection::Fixable(
                    "invalid_previous_status",
                    format!(
                    "previous_comments[{index}]: status должен быть fixed, remaining или unclear"
                ),
                ));
            }
        }
        let covered: std::collections::BTreeSet<&str> = self
            .previous_comments
            .iter()
            .map(|previous| previous.discussion_id.as_str())
            .collect();
        for id in own_open {
            if !covered.contains(id.as_str()) {
                errors.push(Rejection::Fixable("missing_thread_status", format!(
                    "previous_comments: у обсуждения {id} (открытый тред ревьювера) нет статуса fixed | remaining | unclear"
                )));
            }
        }

        match self.verdict.as_str() {
            "approve_recommended" => {
                if self
                    .comments
                    .iter()
                    .any(|c| c.severity == "blocker" || c.severity == "major")
                {
                    errors.push(Rejection::Fixable(
                        "approve_severity",
                        "approve_recommended при замечании blocker/major невозможен".into(),
                    ));
                }
                if !self.questions_for_humans.is_empty() {
                    errors.push(Rejection::Fixable(
                        "approve_questions",
                        "approve_recommended при вопросах людям невозможен".into(),
                    ));
                }
            }
            "changes_requested" if blocker_or_major_facts == 0 => {
                errors.push(Rejection::Fixable(
                    "changes_without_fact",
                    "changes_requested требует хотя бы один факт blocker/major с evidence. \
                     Твои замечания сейчас только minor/nit или предположения: либо подними \
                     замечание до fact blocker/major (если это реально ломает поведение), \
                     либо поставь approve_recommended (если всё minor) или needs_human"
                        .into(),
                ));
            }
            "needs_human" if self.questions_for_humans.is_empty() => {
                errors.push(Rejection::Fixable(
                    "needs_human_without_question",
                    "needs_human требует вопрос в questions_for_humans".into(),
                ));
            }
            _ => {}
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// `req:not-checked`, `agr:review-validator`: запись про exploratory у
    /// ревьювера постоянна — бот систему не запускает. Пропустила модель — её
    /// добавляет код и возвращает `true` для журнала; своя запись модели
    /// (в любой формулировке) не трогается.
    pub fn ensure_exploratory(&mut self) -> bool {
        if self.not_checked.iter().any(mentions_exploratory) {
            return false;
        }
        self.not_checked.push(NotChecked {
            area: "exploratory в запущенной системе".into(),
            reason: "ревьювер систему не запускает".into(),
        });
        true
    }

    /// Замечания, свёрнутые в открытые треды (`req:review-publish`): из
    /// отчёта не удаляются — текст остаётся в журнале, памяти и валидаторе
    /// (`req:audit`), публикацией они не становятся (издатель пропускает).
    pub fn covered_comments(&self) -> Vec<&Comment> {
        self.comments
            .iter()
            .filter(|comment| comment.covered_by.is_some())
            .collect()
    }

    /// Счётчик severity для сводки: свёрнутые в открытые треды не считаются —
    /// счётчик сходится с новыми заметками, а не с уже стоящими в MR.
    /// Правило вердикта (`changes_requested` при blocker/major факте) считает
    /// отдельно и свёрнутые включает: открытый блокирующий тред — находка.
    pub fn counts_by_severity(&self) -> [usize; 4] {
        let mut counts = [0usize; 4];
        for comment in &self.comments {
            if comment.covered_by.is_some() {
                continue;
            }
            match comment.severity.as_str() {
                "blocker" => counts[0] += 1,
                "major" => counts[1] += 1,
                "minor" => counts[2] += 1,
                "nit" => counts[3] += 1,
                _ => {}
            }
        }
        counts
    }
}

fn evidence_id(evidence: &str) -> &str {
    evidence.split(['#', ' ', ':']).next().unwrap_or(evidence)
}

fn validate_fact_location(
    registry: &Registry,
    name: &str,
    evidence: &str,
    file: &str,
    line: u64,
) -> Result<(), Rejection> {
    if file.is_empty() || line == 0 {
        return Err(Rejection::Fatal("missing_location", format!("{name}: факт без файл:строка отклоняет отчёт")));
    }
    if registry.get(evidence_id(evidence)).is_none() {
        return Err(Rejection::Fatal("unknown_evidence", format!("{name}: evidence {evidence:?} не из результатов этого прогона — отчёт отклонён")));
    }
    if registry.location_for_evidence(evidence, file, line) == LineSeen::NotSeen {
        let hint = registry.mr_diff_at(file, line).map_or_else(
            || format!("Прочитай get_file_contents для {file} с around_line={line} на проверяемом head."),
            |id| format!("Эта координата показана в {id}. Сверь текст именно этой строки и, если замечание подтверждается, укажи {id} в evidence. Второй источник можно привести в тексте."),
        );
        return Err(Rejection::Fatal("unseen_line", format!(
            "{name}: источник {evidence:?} не подтверждает {file}:{line}. {hint} Если подтверждения нет, убери вывод из фактов."
        )));
    }
    Ok(())
}

/// Явный положительный вывод в последнем предложении. Если в тексте есть и
/// дефект, модель может разделить их при исправлении отчёта.
fn concludes_check_passed(text: &str) -> bool {
    static CONCLUSION: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?ix)
            (?:^|[.!]\s+|\n\s*)
            (?:
                (?:это|реализация|код|поведение|диапазон)\s+
                (?:(?:корректно|полностью)\s+)?
                (?: соответствует\s+(?:задаче|требовани\w+|контракту|ожидани\w+)
                  | совпадает\s+с\s+(?:договор[её]нностью|контрактом|требовани\w+) )
              | (?:(?:проверил[аи]?|подтверждаю)[\s,—:]+)?вс[её]\s+(?:корректно|в\s+порядке)
                (?:,\s*править\s+не\s+требуется)?
              | правок\s+не\s+требуется | не\s+требуется\s+правок
              | (?:this|the\s+implementation)\s+(?:matches|satisfies|complies\s+with)\s+
                (?:the\s+)?(?:contract|requirements?|specification|expected\s+behaviou?r)
            )
            \b[^.!?,;:\n]*[.!]?\s*$
        ").expect("вывод об успешной проверке")
    });
    CONCLUSION.is_match(text.trim())
}

/// `req:not-checked`: формулировка модели вольная — маркер «exploratory» или
/// «исследовательск…» в любом поле записи. Только английское слово и только в
/// `area` модель то и дело пересказывала по-русски или соседним полем, и отчёт
/// падал на ровном месте.
fn mentions_exploratory(item: &NotChecked) -> bool {
    let marker = |text: &str| {
        let text = text.to_lowercase();
        text.contains("exploratory") || text.contains("исследовательск")
    };
    marker(&item.area) || marker(&item.reason)
}

impl MrRef {
    pub fn from_merge_request(mr: &Value) -> MrRef {
        let number = mr
            .get("project_id")
            .and_then(Value::as_i64)
            .map(|id| id.to_string())
            .or_else(|| {
                mr.get("references")
                    .and_then(|r| r.get("full"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_default();
        let repo = mr
            .get("references")
            .and_then(|r| r.get("full"))
            .and_then(Value::as_str)
            .and_then(|full| full.split('!').next().map(str::to_string))
            .unwrap_or(number);
        MrRef {
            id: format!(
                "!{}",
                mr.get("iid").and_then(Value::as_i64).unwrap_or_default()
            ),
            repo,
            title: mr
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        }
    }
}

/// Рендер заметки для GitLab: severity, факт/предположение, предложение.
/// Строка не указывается: заметка уже привязана к строке diff, а evidence `evN` —
/// внутренний идентификатор реестра, человеку в GitLab он ничего не говорит.
pub fn render_comment(comment: &Comment) -> String {
    format!("{}{}", note_heading(&comment.title), render_comment_body(comment))
}

/// Старые отчёты без заголовка сохраняют исходное представление заметки.
pub(crate) fn note_heading(title: &str) -> String {
    let title = crate::style::clip(title, 100);
    if title.is_empty() {
        return String::new();
    }
    format!("**{}**\n\n", crate::style::escape(&title))
}

/// Снимает только отдельную первую жирную строку, оставляя прежний формат метаданных.
pub(crate) fn without_note_heading(body: &str) -> &str {
    let Some((line, rest)) = body.split_once("\n\n") else { return body };
    match line.strip_prefix("**").and_then(|line| line.strip_suffix("**")) {
        Some(title) if !title.contains("**") && !title.contains('\n') => rest,
        _ => body,
    }
}

pub(crate) fn render_comment_body(comment: &Comment) -> String {
    let kind = if comment.kind == "fact" {
        "факт"
    } else {
        "предположение"
    };
    let mut text = format!(
        "**{}** ({}) — {}",
        comment.severity.to_uppercase(),
        kind,
        comment.text
    );
    // Блок — только с содержимым: применение пустого блока в GitLab удаляет
    // строку, на которой стоит заметка.
    if let Some(suggestion) = comment
        .suggestion
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        text.push_str(&format!(
            "\n\nПредлагаемое изменение (применяет человек):\n```suggestion\n{suggestion}\n```"
        ));
    }
    text
}

/// Сводка для людей (`agr:review-summary`): вердикт, счётчик по severity,
/// ссылка на MR, первый блокирующий вопрос и результаты успешных проверок.
pub fn render_summary(report: &ReviewReport, mr_url: &str) -> String {
    use crate::style::{bold, color, escape, link, quote, severity_line, verdict_badge, verdict_color};
    let counts = report.counts_by_severity();
    let (mr_id, mr_repo) = report
        .mr
        .clone()
        .map(|mr| (mr.id, mr.repo))
        .unwrap_or_else(|| ("!—".into(), "—".into()));
    let target = escape(&format!("{mr_id} {mr_repo}"));
    let target = if mr_url.is_empty() { target } else { link(&target, mr_url) };
    let mut text = format!(
        "{} {} {} — {target} · {}",
        verdict_badge(&report.verdict),
        bold("[ревью]"),
        color(&escape(&report.verdict), verdict_color(&report.verdict)),
        severity_line(counts[0] as u32, counts[1] as u32, counts[2] as u32, counts[3] as u32),
    );
    if let Some(question) = report
        .questions_for_humans
        .iter()
        .find(|question| question.blocking)
    {
        text.push('\n');
        text.push_str(&quote(&format!("❓ {} — блокирует", escape(&question.question))));
    }
    if !report.confirmations.is_empty() {
        let checks: Vec<_> = report.confirmations.iter()
            .map(|check| escape(&crate::style::clip(&check.text, 180)))
            .collect();
        text.push_str(&format!("\nПроверено: {}", checks.join(" ")));
    }
    text
}

/// Модели, которые отвечали в ревью, — в первую строку сводки для людей
/// (`agr:review-summary`); в заметку для GitLab они не идут. Несколько — цепочкой.
pub fn with_models(summary: &str, models: &[String]) -> String {
    if models.is_empty() {
        return summary.to_string();
    }
    let tag = format!(" · модель {}", models.join(" → "));
    match summary.split_once('\n') {
        Some((first, rest)) => format!("{first}{tag}\n{rest}"),
        None => format!("{summary}{tag}"),
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn report(verdict: &str) -> ReviewReport {
        serde_json::from_value(json!({
            "verdict": verdict,
            "comments": [],
            "not_checked": [{"area": "exploratory в запущенной системе", "reason": "ревьювер систему не запускает"}],
            "questions_for_humans": [],
            "checklist": [{"area": "correctness", "status": "clean", "note": "смотрела"}]
        }))
        .unwrap()
    }

    /// `agr:review-validator`: оговорка, расхождение или вопрос могут быть находкой.
    #[test]
    fn distinguishes_a_passed_check_from_a_contract_violation_or_question() {
        for text in [
            "Подтверждаю, всё в порядке, править не требуется.",
            "Диапазон совпадает с контрактом.",
            "The implementation matches the specification.",
        ] {
            assert!(concludes_check_passed(text), "{text}");
        }
        for text in [
            "Это не соответствует требованиям.",
            "Это соответствует контракту?",
            "Диапазон совпадает с контрактом, но проверка отбрасывает верхнюю границу.",
            "This matches the specification. The decoder still rejects zero.",
        ] {
            assert!(!concludes_check_passed(text), "{text}");
        }
    }

    /// `agr:review-publish`: применение пустого блока ```suggestion в GitLab
    /// удаляет строку заметки — пустое предложение не рендерится вовсе
    /// (иначе применение стирает соседнюю строку).
    #[test]
    fn never_renders_an_empty_suggestion_block() {
        let mut comment = Comment {
            title: String::new(),
            file: "src/x.rs".into(),
            line: 2,
            kind: "fact".into(),
            severity: "major".into(),
            text: "тут нечего предлагать".into(),
            evidence: "ev1".into(),
            suggestion: None,
            covered_by: None,
            subject: None, area: None,
        };
        for empty in ["", "   \n\t "] {
            comment.suggestion = Some(empty.into());
            let rendered = render_comment(&comment);
            assert!(!rendered.contains("suggestion"), "{rendered}");
            assert_eq!(rendered, "**MAJOR** (факт) — тут нечего предлагать");
        }
        comment.suggestion = Some("LOG.warn(\"…\")".into());
        assert!(render_comment(&comment).contains("```suggestion"));
    }

    /// Пустое предложение в отчёте — то же, что отсутствие поля.
    #[test]
    fn parses_an_empty_suggestion_as_absent() {
        let value = json!({"file": "src/x.rs", "line": 2, "type": "fact", "severity": "minor",
            "text": "текст", "evidence": "ev1", "suggestion": "  "});
        let comment: Comment = serde_json::from_value(value).unwrap();
        assert_eq!(comment.suggestion, None);
    }

    fn expected_mr() -> MrRef {
        MrRef {
            id: "!42".into(),
            repo: "group/service".into(),
            title: String::new(),
        }
    }

    fn registry_with_diff() -> Registry {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([{"old_path": "src/x.rs", "new_path": "src/x.rs", "diff": "@@ -1,2 +1,3 @@\n ctx\n+added\n ctx2"}]),
        );
        registry
    }

    /// `req:evidence`: факт без evidence из реестра отклоняет отчёт целиком.
    #[test]
    fn rejects_the_whole_report_when_a_fact_lacks_seen_evidence() {
        let mut report = report("changes_requested");
        report.comments = vec![Comment {
            title: String::new(),
            file: "src/x.rs".into(),
            line: 2,
            kind: "fact".into(),
            severity: "major".into(),
            text: "нет проверки".into(),
            evidence: "ev9".into(),
            suggestion: None,
            covered_by: None,
            subject: None, area: None,
        }];
        let errors = report
            .validate(&registry_with_diff(), &expected_mr(), &[], &[])
            .unwrap_err();
        assert!(
            errors.iter().any(|e| matches!(e, Rejection::Fatal(_, _))),
            "{errors:?}"
        );
    }

    /// `agr:review-validator`: факт со строкой вне полученного diff — тоже Fatal.
    #[test]
    fn rejects_a_fact_pointing_to_a_line_not_seen_in_the_diff() {
        let mut registry = registry_with_diff();
        let id = registry.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([{"old_path": "y.rs", "new_path": "y.rs", "diff": "@@ -1 +1,2 @@\n+a\n b"}]),
        );
        let mut report = report("changes_requested");
        report.comments = vec![Comment {
            title: String::new(),
            file: "src/x.rs".into(),
            line: 777,
            kind: "fact".into(),
            severity: "blocker".into(),
            text: "страшное".into(),
            evidence: id,
            suggestion: None,
            covered_by: None,
            subject: None, area: None,
        }];
        let errors = report
            .validate(&registry, &expected_mr(), &[], &[])
            .unwrap_err();
        assert!(
            errors.iter().any(|e| matches!(e, Rejection::Fatal(_, _))),
            "{errors:?}"
        );
    }

    #[test]
    fn accepts_a_fact_that_was_actually_seen() {
        let registry = registry_with_diff();
        let mut report = report("changes_requested");
        report.comments = vec![Comment {
            title: String::new(),
            file: "src/x.rs".into(),
            line: 2,
            kind: "fact".into(),
            severity: "blocker".into(),
            text: "нет проверки".into(),
            evidence: "ev1#L2".into(),
            suggestion: None,
            covered_by: None,
            subject: None, area: None,
        }];
        assert_eq!(report.validate(&registry, &expected_mr(), &[], &[]), Ok(()));
    }

    /// `req:review-verdict`: approve_recommended невозможен при major и вопросах;
    /// changes_requested невозможен без blocker/major факта.
    #[test]
    fn enforces_the_verdict_rules() {
        let registry = registry_with_diff();
        let mut approve = report("approve_recommended");
        approve.comments = vec![Comment {
            title: String::new(),
            file: "src/x.rs".into(),
            line: 2,
            kind: "assumption".into(),
            severity: "major".into(),
            text: "подозрительно".into(),
            evidence: "ev1".into(),
            suggestion: None,
            covered_by: None,
            subject: None, area: None,
        }];
        let errors = approve
            .validate(&registry, &expected_mr(), &[], &[])
            .unwrap_err();
        assert!(errors
            .iter()
            .any(|e| matches!(e, Rejection::Fixable(_, m) if m.contains("approve_recommended"))));

        let bare = report("changes_requested");
        let errors = bare
            .validate(&registry, &expected_mr(), &[], &[])
            .unwrap_err();
        assert!(errors
            .iter()
            .any(|e| matches!(e, Rejection::Fixable(_, m) if m.contains("changes_requested"))));
    }

    /// `req:not-checked`: раздел не бывает пустым и содержит exploratory.
    #[test]
    fn refuses_an_empty_not_checked_section() {
        let mut empty = report("approve_recommended");
        empty.not_checked = vec![];
        let errors = empty
            .validate(&Registry::default(), &expected_mr(), &[], &[])
            .unwrap_err();
        assert!(!errors.is_empty());

        let mut no_exploratory = report("approve_recommended");
        no_exploratory.not_checked = vec![NotChecked {
            area: "производительность".into(),
            reason: "нет".into(),
        }];
        let errors = no_exploratory
            .validate(&Registry::default(), &expected_mr(), &[], &[])
            .unwrap_err();
        assert!(errors
            .iter()
            .any(|e| matches!(e, Rejection::Fixable(_, m) if m.contains("exploratory"))));
    }

    /// `agr:review-plan`: итог по рубрикам обязателен — пустой checklist
    /// возвращается модели с готовой записью; rubric correctness обязательна,
    /// чужие area и status отклоняются.
    #[test]
    fn requires_a_checklist_with_correctness_and_known_areas() {
        let mut empty = report("approve_recommended");
        empty.checklist = vec![];
        let errors = empty
            .validate(&Registry::default(), &expected_mr(), &[], &[])
            .unwrap_err();
        assert!(errors.iter().any(|e| matches!(
            e,
            Rejection::Fixable(_, m) if m.contains("checklist пуст") && m.contains("correctness")
        )), "{errors:?}");

        let mut no_correctness = report("approve_recommended");
        no_correctness.checklist = vec![ChecklistResult {
            area: "security".into(),
            status: "clean".into(),
            note: "смотрела".into(),
        }];
        let errors = no_correctness
            .validate(&Registry::default(), &expected_mr(), &[], &[])
            .unwrap_err();
        assert!(
            errors.iter().any(|e| matches!(
                e,
                Rejection::Fixable(_, m) if m.contains("нужна рубрика correctness")
            )),
            "{errors:?}"
        );

        let mut bad = report("approve_recommended");
        bad.checklist = vec![
            ChecklistResult {
                area: "correctness".into(),
                status: "clean".into(),
                note: "смотрела".into(),
            },
            ChecklistResult {
                area: "стиль".into(),
                status: "непонятно".into(),
                note: "х".into(),
            },
        ];
        let errors = bad
            .validate(&Registry::default(), &expected_mr(), &[], &[])
            .unwrap_err();
        assert!(
            errors.iter().any(|e| matches!(
                e,
                Rejection::Fixable(_, m) if m.contains("не из списка")
            )),
            "{errors:?}"
        );
    }

    /// `agr:review-validator`: раздел, пропущенный в JSON, читается пустым —
    /// модель получает отказ с готовой записью, а не сухую ошибку схемы, и
    /// исправляет с одной попытки.
    #[test]
    fn treats_a_missing_not_checked_section_as_empty_and_coaches() {
        let report: ReviewReport = serde_json::from_value(json!({
            "verdict": "approve_recommended",
            "comments": []
        }))
        .unwrap();
        assert!(report.not_checked.is_empty());
        let errors = report
            .validate(&Registry::default(), &expected_mr(), &[], &[])
            .unwrap_err();
        assert!(errors.iter().any(|e| matches!(
            e,
            Rejection::Fixable(_, m) if m.contains("\"area\"") && m.contains("exploratory")
        )));
    }

    /// `req:not-checked`, `agr:review-validator`: пропущенную запись про
    /// exploratory добавляет код, свою запись модели не дублирует.
    #[test]
    fn code_adds_the_missing_exploratory_entry_once() {
        let mut empty = report("approve_recommended");
        empty.not_checked.clear();
        assert!(empty.ensure_exploratory());
        assert_eq!(
            empty.validate(&Registry::default(), &expected_mr(), &[], &[]),
            Ok(())
        );
        assert!(!empty.ensure_exploratory());
        assert_eq!(empty.not_checked.len(), 1);

        let mut other = report("approve_recommended");
        other.not_checked = vec![NotChecked {
            area: "производительность".into(),
            reason: "не успел".into(),
        }];
        assert!(other.ensure_exploratory());
        assert_eq!(other.not_checked.len(), 2);
        assert_eq!(other.not_checked[0].area, "производительность");

        let mut own = report("approve_recommended");
        own.not_checked = vec![NotChecked {
            area: "Исследовательское тестирование".into(),
            reason: "вне ревью".into(),
        }];
        assert!(!own.ensure_exploratory());
        assert_eq!(own.not_checked.len(), 1);
    }

    /// `req:not-checked`: exploratory-запись узнаётся в любой формулировке —
    /// русской или словом в reason; отказ содержит готовую запись для
    /// исправления.
    #[test]
    fn accepts_a_russian_worded_exploratory_entry() {
        let mut russian = report("approve_recommended");
        russian.not_checked = vec![NotChecked {
            area: "Исследовательское тестирование в запущенной системе".into(),
            reason: "ревьювер систему не запускает".into(),
        }];
        assert_eq!(
            russian.validate(&Registry::default(), &expected_mr(), &[], &[]),
            Ok(())
        );

        let mut word_in_reason = report("approve_recommended");
        word_in_reason.not_checked = vec![NotChecked {
            area: "запущенная система".into(),
            reason: "исследовательская проверка не проводилась".into(),
        }];
        assert_eq!(
            word_in_reason.validate(&Registry::default(), &expected_mr(), &[], &[]),
            Ok(())
        );

        let mut no_marker = report("approve_recommended");
        no_marker.not_checked = vec![NotChecked {
            area: "производительность".into(),
            reason: "не успел".into(),
        }];
        let errors = no_marker
            .validate(&Registry::default(), &expected_mr(), &[], &[])
            .unwrap_err();
        assert!(errors.iter().any(|e| matches!(
            e,
            Rejection::Fixable(_, m) if m.contains("\"area\"")
        )));
    }

    /// `agr:review-publish`: каждый открытый тред ревьювера получает статус в
    /// previous_comments — молча пропустить исправленное замечание модель
    /// не может, без статуса тред никто не закроет.
    #[test]
    fn demands_a_status_for_every_open_thread_of_the_reviewer() {
        let mut silent = report("approve_recommended");
        silent.previous_comments = vec![];
        let own = vec!["d1".to_string(), "d2".to_string()];
        let errors = silent
            .validate(&Registry::default(), &expected_mr(), &own, &[])
            .unwrap_err();
        assert!(errors
            .iter()
            .any(|e| matches!(e, Rejection::Fixable(_, m) if m.contains("d1"))));
        assert!(errors
            .iter()
            .any(|e| matches!(e, Rejection::Fixable(_, m) if m.contains("d2"))));

        let mut covered = report("approve_recommended");
        covered.previous_comments = vec![
            PreviousComment {
                discussion_id: "d1".into(),
                status: "fixed".into(),
                note: None,
            },
            PreviousComment {
                discussion_id: "d2".into(),
                status: "remaining".into(),
                note: None,
            },
        ];
        assert_eq!(
            covered.validate(&Registry::default(), &expected_mr(), &own, &[]),
            Ok(())
        );
    }

    /// `agr:review-publish`: covered_by обязан ссылаться на открытый тред MR
    /// (свой или чужой) — иначе издатель свернул бы замечание в несуществующее
    /// обсуждение.
    #[test]
    fn covered_by_must_reference_an_open_thread() {
        let registry = registry_with_diff();
        let mut report = report("changes_requested");
        report.comments = vec![Comment {
            title: String::new(),
            file: "src/x.rs".into(),
            line: 2,
            kind: "fact".into(),
            severity: "major".into(),
            text: "объём MR уже заголовка".into(),
            evidence: "ev1".into(),
            suggestion: None,
            covered_by: Some("d-чужой".into()),
            subject: None, area: None,
        }];
        let open = vec!["d-своё".to_string(), "d-чужой".to_string()];
        assert_eq!(
            report.validate(&registry, &expected_mr(), &[], &open),
            Ok(()),
            "ссылка на открытый тред допустима — свой он или чужой"
        );
        report.comments[0].covered_by = Some("d-закрытый".into());
        let errors = report
            .validate(&registry, &expected_mr(), &[], &open)
            .unwrap_err();
        assert!(errors.iter().any(|e| matches!(
            e,
            Rejection::Fixable(_, m) if m.contains("d-закрытый") && m.contains("covered_by")
        )));
    }

    /// `agr:review-publish` (`req:audit`): свёрнутое в открытый тред замечание
    /// остаётся в отчёте — текст не теряется до журнала и памяти, — но
    /// счётчик сводки считает только новые заметки; правило вердикта
    /// blocker/major считает и свёрнутые: открытый блокирующий тред — находка.
    #[test]
    fn covered_comments_stay_in_the_report_but_not_in_the_summary_counts() {
        let mut report = report("changes_requested");
        let base = |covered: Option<&str>, severity: &str| Comment {
            title: String::new(),
            file: "src/x.rs".into(),
            line: 2,
            kind: "fact".into(),
            severity: severity.into(),
            text: "замечание".into(),
            evidence: "ev1".into(),
            suggestion: None,
            covered_by: covered.map(str::to_string),
            subject: None, area: None,
        };
        report.comments = vec![
            base(Some("d1"), "major"),
            base(None, "major"),
            base(Some("d2"), "minor"),
        ];
        let covered = report.covered_comments();
        assert_eq!(covered.len(), 2, "свёрнутые видны списком");
        assert!(covered.iter().all(|comment| comment.covered_by.is_some()));
        // Отчёт не урезан: текст свёрнутых доступен журналу и памяти.
        assert_eq!(report.comments.len(), 3);
        // Сводка считает только новые.
        let counts = report.counts_by_severity();
        assert_eq!(counts[1], 1, "major-счётчик без свёрнутых");
        assert_eq!(counts[2], 0);
        // Правило вердикта (блокер/мажор факт) свёрнутые включает: открытый
        // блокирующий тред — стоящая находка, вердикт остаётся обоснованным.
        let open = vec!["d1".to_string(), "d2".to_string()];
        assert!(
            report
                .validate(&registry_with_diff(), &expected_mr(), &[], &open)
                .is_ok(),
            "changes_requested при свёрнутом major-факте остаётся обоснованным"
        );
    }

    /// `agr:review-validator`: `requires_approval` у передачи выставляет код.
    #[test]
    fn refuses_a_report_about_another_mr() {
        let mut report = report("approve_recommended");
        report.mr = Some(MrRef {
            id: "!42".into(),
            repo: "group/service".into(),
            title: String::new(),
        });
        let other = MrRef {
            id: "!43".into(),
            repo: "group/service".into(),
            title: String::new(),
        };
        let errors = report
            .validate(&Registry::default(), &other, &[], &[])
            .unwrap_err();
        assert!(errors.iter().any(|e| matches!(e, Rejection::Fatal(_, _))));
    }

    /// `agr:review-summary`: модели ревью — в первой строке, вторая строка
    /// (блокирующий вопрос) остаётся второй; без моделей сводка прежняя.
    #[test]
    fn puts_the_models_on_the_first_summary_line() {
        let two = "[ревью] changes_requested — !1 g/p · blocker 1\n❓ вопрос — блокирует";
        let models = vec!["glm-4.7".to_string(), "Claude-Opus 5.5".to_string()];
        let line = with_models(two, &models);
        assert_eq!(
            line,
            "[ревью] changes_requested — !1 g/p · blocker 1 · модель glm-4.7 → Claude-Opus 5.5\n❓ вопрос — блокирует"
        );
        assert_eq!(
            with_models("[ревью] pass", &models[..1]),
            "[ревью] pass · модель glm-4.7"
        );
        assert_eq!(with_models(two, &[]), two);
    }

    /// `agr:review-summary`: сводка — одна-две строки (вердикт, счётчик,
    /// ссылка; блокирующий вопрос — второй строкой), без «не проверял» и
    /// повторов заметок.
    #[test]
    fn renders_a_one_to_two_line_summary_for_the_ops_room() {
        let mut changes = report("changes_requested");
        changes.mr = Some(expected_mr());
        changes.comments = (1..=3)
            .map(|n| Comment {
                title: String::new(),
                file: "src/x.rs".into(),
                line: n,
                kind: "fact".into(),
                severity: "minor".into(),
                text: format!("замечание {n}"),
                evidence: "ev1".into(),
                suggestion: None,
                covered_by: None,
            subject: None, area: None,
            })
            .collect();
        changes.questions_for_humans = vec![Question {
            title: String::new(),
            question: "как быть?".into(),
            context_refs: vec![],
            blocking: true,
        }];
        let summary = render_summary(&changes, "http://gitlab/mr/42");
        assert_eq!(summary.lines().count(), 2);
        assert!(summary.starts_with("⛔ **[ревью]**"), "{summary}");
        assert!(summary.contains("changes_requested") && summary.contains("[!42 group/service](http://gitlab/mr/42)"), "{summary}");
        assert!(summary.contains("🟨 minor 3"), "{summary}");
        assert!(summary.contains("> ❓ как быть? — блокирует"), "{summary}");
        assert!(!summary.contains("замечание 1"));
        assert!(!summary.contains("Не проверял"));

        // Без блокирующего вопроса — одна строка.
        let calm = render_summary(&report("approve_recommended"), "http://gitlab/mr/42");
        assert_eq!(calm.lines().count(), 1);
    }


    /// `agr:review-publish`: метка ревью в заметке читается обратно.
    #[test]
    fn round_trips_the_hidden_review_label() {
        let body = format!("текст замечания\n{}", review_label("r17"));
        assert_eq!(review_id_of(&body), Some("r17"));
        assert_eq!(review_id_of("без метки"), None);
    }

    /// `req:secrets`: секрет в добавленной строке — major-предположение кода, а
    /// буквальный маркер `[СЕКРЕТ]` в исходнике (код самого маскировщика) — нет.
    /// Значения в тексте нет; удалённая и контекстная строка — не находка.
    #[test]
    fn flags_real_secrets_in_added_lines_and_ignores_marker_literals() {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([{
                "old_path": "src/conf.rs", "new_path": "src/conf.rs",
                "diff": "@@ -2,3 +2,5 @@\n ctx\n-token: oldsecret-1234567\n ctx\n+api_key: abcd-1234-efgh-5678\n+let m = json!(\"[СЕКРЕТ]\");"
            }]),
        );
        let redactor = crate::redact::Redactor::new(vec![]);
        let comments = code_secret_comments(&registry, &redactor);
        assert_eq!(comments.len(), 1, "{comments:?}");
        assert_eq!(
            (comments[0].file.as_str(), comments[0].line),
            ("src/conf.rs", 4)
        );
        assert_eq!(comments[0].severity, "major");
        assert_eq!(comments[0].kind, "assumption");
        assert!(
            !comments[0].text.contains("abcd-1234"),
            "значения в тексте нет"
        );
        assert!(code_secret_comments(&Registry::default(), &redactor).is_empty());
    }

    /// `req:review-scope`: украинские буквы и CJK в прозе — нарушение языка,
    /// в коде (обратные кавычки) — нет; русский и English проходят.
    #[test]
    fn forbids_ukrainian_and_cjk_prose_but_not_code() {
        assert_eq!(forbidden_script("Перевірка артефакту"), Some("украинские буквы"));
        assert!(forbidden_script("жорстко прив'язаний").is_some());
        assert!(forbidden_script("версия 不正确").is_some());
        assert!(forbidden_script("こんにちは").is_some());
        assert!(forbidden_script("Проверка артефакта, ё и ъ — норма. English too.").is_none());
        assert!(forbidden_script("в тесте литерал `привіт` и ```\n你好\n``` не язык").is_none());
        assert!(forbidden_script("после `кода` слово «привіт»").is_some());
    }

    /// `req:review-claims`: «не вызывается» при вызове в том же файле — отказ.
    #[test]
    fn contradicts_an_unused_claim_when_the_file_calls_it() {
        let mut registry = Registry::default();
        registry.register(
            "get_file_contents",
            &serde_json::json!({"file_path": "A.java", "ref": "abc"}),
            serde_json::json!("class A {\n  void clearCache(String s) {}\n  void clearInput() {\n    clearCache(x);\n  }\n}\n"),
        );
        let report: ReviewReport = serde_json::from_value(serde_json::json!({
            "verdict": "needs_human", "comments": [{
                "file": "A.java", "line": 2, "type": "fact", "severity": "nit",
                "text": "Метод `clearCache(String key)` нигде не вызывается — мёртвый.", "evidence": ""}],
            "not_checked": [], "questions_for_humans": [], "previous_comments": []
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        let found = report.contradicted_unused_claims(&registry);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].1.contains("A.java:4"));
    }

    /// `agr:review-severity`: security-находка minor/nit + assumption помечается
    /// к переоформлению; fact major или замечание без area — нет.
    #[test]
    fn flags_security_findings_with_low_severity() {
        let report: ReviewReport = serde_json::from_value(serde_json::json!({
            "verdict": "needs_human", "comments": [
                {"file": "a.rs", "line": 1, "type": "assumption", "severity": "minor",
                 "text": "возможно, задумано", "evidence": "", "area": "security"},
                {"file": "a.rs", "line": 2, "type": "fact", "severity": "major",
                 "text": "секрет", "evidence": "", "area": "security"},
                {"file": "a.rs", "line": 3, "type": "assumption", "severity": "minor",
                 "text": "без рубрики", "evidence": ""}
            ],
            "not_checked": [], "questions_for_humans": [], "previous_comments": []
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(report.security_downgraded(), vec![0]);
    }

    /// `req:review-claims`: имя для проверки «не вызывается» берётся из subject,
    /// а не из кавычек в прозе.
    #[test]
    fn subject_drives_the_unused_claim_check_without_backticks() {
        let mut registry = Registry::default();
        registry.register(
            "get_file_contents",
            &serde_json::json!({"file_path": "A.java", "ref": "abc"}),
            serde_json::json!("class A {\n  void clearCache(String s) {}\n  void clearInput() {\n    clearCache(x);\n  }\n}\n"),
        );
        let report: ReviewReport = serde_json::from_value(serde_json::json!({
            "verdict": "needs_human", "comments": [{
                "file": "A.java", "line": 2, "type": "fact", "severity": "nit",
                "text": "метод нигде не вызывается — мёртвый.", "evidence": "",
                "subject": ["clearCache"]}],
            "not_checked": [], "questions_for_humans": [], "previous_comments": []
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        let found = report.contradicted_unused_claims(&registry);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].1.contains("A.java:4"));
    }

    /// `agr:review-suggestion-verify`: правка с символом, которого нет в
    /// прочитанном файле целиком, помечается неразрешённым; существующий символ —
    /// нет. Применённый вид подставляет правку на место якорной строки.
    #[test]
    fn flags_a_suggestion_referencing_an_unknown_symbol() {
        let mut registry = Registry::default();
        registry.register(
            "get_file_contents",
            &serde_json::json!({"file_path": "src/x.rs", "ref": "abc"}),
            serde_json::json!(
                "fn compute(a: i32) -> i32 { a + 1 }\nfn main() {\n    let r = compute(1);\n}\n"
            ),
        );
        let report: ReviewReport = serde_json::from_value(serde_json::json!({
            "verdict": "needs_human", "comments": [{
                "file": "src/x.rs", "line": 4, "type": "fact", "severity": "minor",
                "text": "ошибка в вычислении", "evidence": "",
                "suggestion": "let r = compute_total(1);"}],
            "not_checked": [], "questions_for_humans": [], "previous_comments": []
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        let checks = report.suggestion_checks(&registry);
        assert_eq!(checks.len(), 1, "{checks:?}");
        let (index, applied, unresolved) = &checks[0];
        assert_eq!(*index, 0);
        assert!(
            unresolved.contains(&"compute_total".to_string()),
            "{unresolved:?}"
        );
        assert!(
            !unresolved.contains(&"compute".to_string()),
            "compute есть в файле: {unresolved:?}"
        );
        assert!(
            applied.contains("+ 4: let r = compute_total(1);"),
            "правка подставлена на якорную строку: {applied}"
        );
        assert!(applied.contains("- 4:"), "якорная строка помечена как заменяемая: {applied}");
    }

    /// `agr:review-suggestion-verify`: на частичном hunk (файл не прочитан
    /// целиком) символы не сверяются — локальная переменная вне hunk дала бы
    /// ложный сигнал; но применённый вид всё равно строится.
    #[test]
    fn skips_symbol_check_when_the_file_was_not_read_fully() {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &serde_json::json!({}),
            serde_json::json!([{"old_path": "src/x.rs", "new_path": "src/x.rs",
                "diff": "@@ -1,2 +1,3 @@\n ctx\n+    let r = compute(1);"}]),
        );
        let report: ReviewReport = serde_json::from_value(serde_json::json!({
            "verdict": "needs_human", "comments": [{
                "file": "src/x.rs", "line": 2, "type": "fact", "severity": "minor",
                "text": "ошибка", "evidence": "",
                "suggestion": "let r = compute_total(1);"}],
            "not_checked": [], "questions_for_humans": [], "previous_comments": []
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        let checks = report.suggestion_checks(&registry);
        assert_eq!(checks.len(), 1, "{checks:?}");
        let (_, _, unresolved) = &checks[0];
        assert!(
            unresolved.is_empty(),
            "на частичном hunk символы не сверяются: {unresolved:?}"
        );
    }

    /// `req:review-scope`: русское замечание в английском MR возвращается.
    #[test]
    fn flags_a_comment_in_another_language_than_the_mr() {
        let mut report: ReviewReport = serde_json::from_value(serde_json::json!({
            "verdict": "needs_human", "comments": [{
                "file": "a.yaml", "line": 1, "type": "assumption", "severity": "minor",
                "text": "Значение заявлено в описании, но проверить его против соседнего репозитория нельзя.",
                "evidence": ""}],
            "not_checked": [], "questions_for_humans": [], "previous_comments": []
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        let en = Some(ProseLanguage::English);
        assert_eq!(report.language_mismatches(en).len(), 1);
        assert!(report.language_mismatches(Some(ProseLanguage::Russian)).is_empty());
        assert!(report.language_mismatches(None).is_empty());
        report.comments[0].text = "The value is claimed in the description but cannot be checked here.".into();
        assert!(report.language_mismatches(en).is_empty());
    }

    /// `req:review-scope`: язык замечания следует за языком MR.
    #[test]
    fn detects_prose_language_and_ignores_code() {
        let en = "Render the default color from the theme settings and keep the old layout.";
        let ru = "Значение берётся из настроек темы, старый макет сохраняется как раньше.";
        assert_eq!(prose_language(en, 30), Some(ProseLanguage::English));
        assert_eq!(prose_language(ru, 30), Some(ProseLanguage::Russian));
        assert_eq!(prose_language("`привет мир это код` ok", 30), None);
        assert_eq!(
            prose_language("Проверь `default_color_id` в defaults.yaml и перезапусти сервис", 30),
            Some(ProseLanguage::Russian)
        );
        assert_eq!(
            mr_language("feat(api): configure default item color", "", ""),
            Some(ProseLanguage::English)
        );
        assert_eq!(mr_language("fix: ok", "", ""), None);
        // Описания нет: комментарии людей важнее английского названия.
        assert_eq!(
            mr_language("demo-app test configuration", "", "Почему здесь null для тестовой конфигурации, это намеренно?"),
            Some(ProseLanguage::Russian)
        );
    }

    /// `agr:review-anchor`: замечание, названное идентификаторы которого стоят в
    /// другой строке, переезжает на неё; верно привязанное остаётся.
    #[test]
    fn moves_a_comment_to_the_line_it_names() {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &serde_json::json!({}),
            serde_json::json!([{
                "new_path": "a.rs", "old_path": "a.rs",
                "diff": "@@ -1,6 +1,7 @@\n fn a() {\n+    let model_switch = 1;\n     work();\n     more();\n+    let other = 2;\n     done();\n }"
            }]),
        );
        let comment = |line: u64, text: &str| Comment {
            title: String::new(),
            file: "a.rs".into(),
            line,
            kind: "fact".into(),
            severity: "minor".into(),
            text: text.into(),
            evidence: "ev1".into(),
            suggestion: None,
            covered_by: None,
            subject: None, area: None,
        };
        let mut report = ReviewReport {
            mr: None,
            verdict: "needs_human".into(),
            comments: vec![
                comment(6, "в `model_switch` роль хардкод"),
                comment(2, "в `model_switch` роль хардкод"),
                comment(4, "без кода в кавычках"),
            ],
            previous_comments: vec![],
            assumptions: vec![],
            not_checked: vec![],
            questions_for_humans: vec![],
            checklist: vec![crate::review::ChecklistResult {
                area: "correctness".into(),
                status: "clean".into(),
                note: "смотрела".into(),
            }],
            confirmations: vec![],
            coverage: None,
        };
        let moved = report.reanchor(&registry);
        assert_eq!(moved, vec![(0, 6, 2)]);
        assert_eq!(report.comments[0].line, 2);
        assert_eq!(report.comments[1].line, 2);
        assert_eq!(report.comments[2].line, 4);
    }

    /// `agr:review-anchor`: поле subject привязывает заметку к строке без
    /// обратных кавычек в тексте — структурный заменитель извлечения из прозы.
    #[test]
    fn subject_anchors_a_comment_without_backticks() {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &serde_json::json!({}),
            serde_json::json!([{
                "new_path": "a.rs", "old_path": "a.rs",
                "diff": "@@ -1,6 +1,7 @@\n fn a() {\n+    let model_switch = 1;\n     work();\n     more();\n+    let other = 2;\n     done();\n }"
            }]),
        );
        let mut report = ReviewReport {
            mr: None,
            verdict: "needs_human".into(),
            comments: vec![Comment {
                title: String::new(),
                file: "a.rs".into(),
                line: 6,
                kind: "fact".into(),
                severity: "minor".into(),
                text: "роль захардкожена".into(),
                evidence: "ev1".into(),
                suggestion: None,
                covered_by: None,
                subject: Some(vec!["model_switch".into()]), area: None,
            }],
            previous_comments: vec![],
            assumptions: vec![],
            not_checked: vec![],
            questions_for_humans: vec![],
            checklist: vec![crate::review::ChecklistResult {
                area: "correctness".into(),
                status: "clean".into(),
                note: "смотрела".into(),
            }],
            confirmations: vec![],
            coverage: None,
        };
        let moved = report.reanchor(&registry);
        assert_eq!(moved, vec![(0, 6, 2)], "subject ведёт строку");
        assert_eq!(report.comments[0].line, 2);
    }

    /// `req:secrets`: фикстуры, доки и код маскировщиков не дают находки.
    #[test]
    fn secret_findings_skip_fixture_paths() {
        for path in [
            "agent/src/redact.rs",
            "gitlab/src/masking.rs",
            "docs/notes.md",
            "svc/tests/auth.rs",
            "svc/test_login.py",
            "web/login.test.ts",
            "agent/src/worker/run/tests.rs",
        ] {
            assert!(is_fixture_path(path), "{path}");
        }
        for path in ["deploy/app.service", "src/config.rs", "inventories/prod/vars.yaml"] {
            assert!(!is_fixture_path(path), "{path}");
        }
    }

    /// `agr:review-publish`: в MR уходит отчёт без nit, остальное — как было.
    #[test]
    fn the_published_report_drops_nits_only() {
        let comment = |severity: &str| Comment {
            title: String::new(),
            file: "a.rs".into(),
            line: 1,
            kind: "assumption".into(),
            severity: severity.into(),
            text: format!("замечание {severity}"),
            evidence: "ev1#a.rs:1".into(),
            suggestion: None,
            covered_by: None,
            subject: None, area: None,
        };
        let mut full = report("approve_recommended");
        full.comments = ["major", "nit", "minor", "nit"].map(comment).to_vec();
        let published = full.without_nits();
        let kept: Vec<_> = published
            .comments
            .iter()
            .map(|c| c.severity.as_str())
            .collect();
        assert_eq!(kept, ["major", "minor"]);
        assert_eq!(full.comments.len(), 4, "исходный отчёт не тронут");
        assert_eq!(published.verdict, full.verdict);
    }

    /// `agr:review-publish`: минорные предположения в MR не уходят; факты,
    /// major, security и вердикт — как были.
    #[test]
    fn the_published_report_drops_minor_assumptions_only() {
        let comment = |kind: &str, severity: &str, area: Option<&str>| Comment {
            title: String::new(),
            file: "a.rs".into(),
            line: 1,
            kind: kind.into(),
            severity: severity.into(),
            text: format!("{kind} {severity}"),
            evidence: "ev1#a.rs:1".into(),
            suggestion: None,
            covered_by: None,
            subject: None,
            area: area.map(str::to_string),
        };
        let mut full = report("changes_requested");
        full.comments = vec![
            comment("fact", "major", None),
            comment("assumption", "minor", None),
            comment("fact", "minor", None),
            comment("assumption", "major", None),
            comment("assumption", "minor", Some("security")),
            comment("assumption", "nit", None),
        ];
        let published = full.without_minor_assumptions();
        let kept: Vec<_> = published
            .comments
            .iter()
            .map(|c| format!("{} {}", c.kind, c.severity))
            .collect();
        assert_eq!(
            kept,
            ["fact major", "fact minor", "assumption major", "assumption minor", "assumption nit"]
        );
        assert_eq!(full.comments.len(), 6, "исходный отчёт не тронут");
        assert_eq!(published.verdict, full.verdict);
    }

    /// `agr:review-validator`: message.content не ссылка на message.c;
    /// настоящие пути и символы с длинным расширением проверяются целиком.
    #[test]
    fn ignores_field_names_without_hiding_real_file_references() {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([
                {"new_path":"ui/widget.tsx","old_path":"ui/widget.tsx","new_file":true,
                 "diff":"@@ -0,0 +1 @@\n+function render() {}"}
            ]),
        );
        let comment = |text: &str| Comment {
            title: String::new(),
            file: "ui/widget.tsx".into(),
            line: 1,
            kind: "fact".into(),
            severity: "major".into(),
            text: text.into(),
            evidence: "ev1#ui/widget.tsx:1".into(),
            suggestion: None,
            covered_by: None,
            subject: None,
            area: None,
        };
        let mut report = report("approve_recommended");
        report.comments = vec![
            comment(
                "`message.content`, `message.refusal`, `Response.text` и `data.json_schema` — поля",
            ),
            comment("см. `ui/widget.tsx::render`"),
            comment("см. `missing.c`"),
            comment("см. `ui/widget.tsx::missing_symbol`"),
        ];
        let downgraded = report.ground_references(&registry);
        assert_eq!(
            downgraded
                .iter()
                .map(|(index, _)| *index)
                .collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert_eq!(report.comments[0].kind, "fact");
        assert_eq!(report.comments[0].severity, "major");
        assert_eq!(report.comments[1].kind, "fact");
        assert!(downgraded[0].1.contains("missing.c"));
        assert!(downgraded[1].1.contains("missing_symbol"));
    }

    /// `agr:review-validator`: ссылка на несуществующий файл или символ
    /// понижает замечание до предположения не выше minor, существующая — нет.
    #[test]
    fn downgrades_comments_with_unverified_file_or_symbol_references() {
        let mut registry = Registry::default();
        registry.register(
            "get_merge_request_file_diff",
            &json!({}),
            json!([
                {"old_path": "agent/tests/crash.rs", "new_path": "agent/tests/crash.rs",
                 "new_file": true, "diff": "@@ -0,0 +1,2 @@\n+fn crash() {}\n+fn other() {}"},
                {"old_path": "agent/src/a.rs", "new_path": "agent/src/a.rs",
                 "new_file": false, "diff": "@@ -1,1 +1,2 @@\n ctx\n+fn present() {}"}
            ]),
        );
        let comment = |text: &str, severity: &str, kind: &str| Comment {
            title: String::new(),
            file: "agent/src/a.rs".into(),
            line: 2,
            kind: kind.into(),
            severity: severity.into(),
            text: text.into(),
            evidence: "ev1#agent/src/a.rs:2".into(),
            suggestion: None,
            covered_by: None,
            subject: None, area: None,
        };
        let mut report = report("approve_recommended");
        report.comments = vec![
            comment("`crash.rs::notice_text` защищён", "major", "fact"),
            comment("см. `phantom.rs` рядом", "minor", "fact"),
            comment(
                "`crash.rs::crash` и `agent/src/a.rs::absent_in_hunk` — норма",
                "major",
                "fact",
            ),
            comment(
                "без ссылок на файлы: версия 1.2.3 и http://x.y/z.rs",
                "major",
                "fact",
            ),
        ];
        let downgraded = report.ground_references(&registry);
        assert_eq!(
            downgraded.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
            vec![0, 1]
        );
        assert!(downgraded[0].1.contains("`notice_text` нет в файле"));
        assert_eq!(
            (
                report.comments[0].kind.as_str(),
                report.comments[0].severity.as_str()
            ),
            ("assumption", "minor")
        );
        assert!(report.comments[0].text.contains("не подтверждена"));
        assert_eq!(
            report.comments[2].kind, "fact",
            "полный файл и hunk — не повод"
        );
        assert_eq!(report.comments[2].severity, "major");
        assert_eq!(report.comments[3].severity, "major");
    }
}
