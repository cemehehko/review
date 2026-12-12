//! Проверка утверждений `fact` по прочитанному (`agr:review-validator`).
//!
//! Якорь замечания (файл, строка, evidence) валидатор проверял и раньше, а сами
//! утверждения — нет: «поле было числовым перечислением» уходило в MR как факт
//! при том, что определения типа в прочитанном не было. Здесь две проверки одной
//! функцией [`assess`], чтобы они вместе давали один возврат модели, а не два:
//!
//! 1. **Названные идентификаторы.** Имена в обратных кавычках и в `subject`,
//!    квалифицированные `А::б`, `а.б`, `а->б` и перегрузки `operator=(int)`
//!    должны встречаться в тексте, который модель получила. Квалифицированное
//!    имя ищется целиком (допустим хвост из двух последних компонент), разделители
//!    равноценны, части по одиночке не засчитываются.
//! 2. **Утверждение о типе поля (2б).** Доступ к полю (`a.b`, `a->b`) рядом со
//!    словом-типом остаётся фактом, только когда среди прочитанного есть
//!    определение типа C/C++, в теле которого объявлено это поле.
//!
//! Осознанные пределы правила 2б:
//!
//! * фраза без доступа к полю и без имени поля («поле было числовым
//!   перечислением») не проверяется;
//! * переменная с типом не связывается: определение другого типа с одноимённым
//!   полем подтвердит утверждение. Противоречие объявления (`std::string kind;`
//!   против «числовое») сужает этот предел, но не снимает его.
//!
//! Кроме того, правило 2б знает только C/C++ (по расширению файла замечания и
//! файла определения); для остальных языков проверка пропускается явно.

use crate::evidence::{DefSide, DefinitionText, Registry};
use regex::Regex;
use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Идентификатор короче этого числа знаков не проверяется.
pub const MIN_IDENTIFIER_LEN: usize = 4;

/// Общие слова: их наличие в прочитанном ничего не доказывает, а отсутствие
/// не делает замечание ложным. Сравнение без учёта регистра.
pub const COMMON_WORDS: &[&str] = &[
    "true", "false", "null", "nullptr", "none", "void", "bool", "char", "auto", "const", "this",
    "self", "int", "enum", "string", "struct", "class", "return", "data", "value", "name", "type",
    "size", "list", "item", "text", "code", "error",
];

/// Расширения файлов и доменов: `config.yaml` и `example.org` — не поля.
const NON_CODE_SUFFIXES: &[&str] = &[
    "rs", "py", "ts", "tsx", "js", "go", "java", "kt", "md", "yaml", "yml", "toml", "json", "sh",
    "sql", "hpp", "cpp", "proto", "c", "h", "cc", "cxx", "hh", "txt", "xml", "html", "css", "com",
    "org", "net", "io", "lock", "cfg", "ini", "log",
];

/// Файлы C/C++: только для них работает проверка 2б.
const CPP_EXTENSIONS: &[&str] = &["c", "cc", "cpp", "cxx", "h", "hh", "hpp"];

/// Что читал и что не нашёл валидатор по одному замечанию.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Assessment {
    /// Что именно не подтверждено; пусто — замечание остаётся фактом.
    pub reasons: Vec<String>,
    /// Проверка 2б пропущена: файл замечания не C/C++ (причина для журнала).
    pub skipped: Option<String>,
}

/// То, по чему проверяется утверждение: текст, полученный моделью, и тексты
/// файлов для поиска определений.
pub struct Texts {
    normalized: Vec<String>,
    raw: Vec<String>,
    compacted: OnceCell<Vec<String>>,
    definitions: Vec<DefinitionText>,
}

impl Texts {
    /// Из реестра доставленных артефактов (`Dispatcher::delivered_registry`).
    pub fn from_registry(registry: &Registry, head: &str, base: &str) -> Self {
        let raw = registry.seen_texts();
        Self {
            normalized: raw.iter().map(|text| normalize_separators(text)).collect(),
            raw,
            compacted: OnceCell::new(),
            definitions: registry.definition_texts(head, base),
        }
    }

    /// Только для тестов и разбора: тексты без реестра.
    pub fn from_parts(seen: Vec<String>, definitions: Vec<DefinitionText>) -> Self {
        Self {
            normalized: seen.iter().map(|text| normalize_separators(text)).collect(),
            raw: seen,
            compacted: OnceCell::new(),
            definitions,
        }
    }

    fn compacted(&self) -> &[String] {
        self.compacted.get_or_init(|| self.raw.iter().map(|text| compact(text)).collect())
    }

    fn confirms(&self, candidate: &Candidate) -> bool {
        if let Some(operator) = &candidate.operator {
            let qualifier = candidate.components.split_last().map(|(_, rest)| rest).unwrap_or(&[]);
            let needles: Vec<String> = match qualifier.last() {
                Some(owner) => ["::", ".", "->"].iter().map(|sep| format!("{owner}{sep}{operator}")).collect(),
                None => vec![operator.clone()],
            };
            return self
                .compacted()
                .iter()
                .any(|text| needles.iter().any(|needle| contains_word(text, needle)));
        }
        let needle = candidate.needle();
        self.normalized.iter().any(|text| contains_word(text, &needle))
    }
}

/// Проверяет одно замечание `fact`.
pub fn assess(
    file: &str,
    title: &str,
    text: &str,
    subject: &[String],
    texts: &Texts,
) -> Assessment {
    let mut result = Assessment::default();
    let prose = format!("{title}\n{text}");

    let mut missing: Vec<String> = Vec::new();
    for candidate in candidates(&prose, subject) {
        if !candidate.checked() || texts.confirms(&candidate) {
            continue;
        }
        let shown = candidate.display();
        if !missing.contains(&shown) {
            missing.push(shown);
        }
    }
    if !missing.is_empty() {
        result.reasons.push(format!(
            "в прочитанном нет {}",
            missing.iter().map(|n| format!("`{n}`")).collect::<Vec<_>>().join(", ")
        ));
    }

    let claims = type_claims(&prose);
    if !claims.is_empty() {
        if is_cpp(file) {
            for claim in &claims {
                if let Err(why) = claim_supported(claim, &texts.definitions) {
                    if !result.reasons.contains(&why) {
                        result.reasons.push(why);
                    }
                }
            }
        } else {
            result.skipped = Some(format!(
                "{file}: не C/C++, утверждение о типе поля `{}` не проверено",
                claims.iter().map(|c| c.field.as_str()).collect::<Vec<_>>().join("`, `")
            ));
        }
    }
    result
}

pub fn is_cpp(path: &str) -> bool {
    path.rsplit_once('.').is_some_and(|(_, ext)| CPP_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
}

/// Ключ замечания для учёта попытки возврата: файл и нормализованный текст.
pub fn comment_key(file: &str, text: &str) -> String {
    let flat: Vec<&str> = text.split_whitespace().collect();
    format!("{file}\u{1}{}", flat.join(" ").to_lowercase())
}

// ───────────────────────── идентификаторы ─────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate {
    components: Vec<String>,
    /// Последний разделитель: `.` и `->` — доступ к полю, `::` — область видимости.
    field_access: bool,
    /// `operator=(int` без закрывающей скобки, пробелы схлопнуты [`compact`].
    operator: Option<String>,
    /// Вся запись, как её написала модель.
    written: String,
}

impl Candidate {
    fn checked(&self) -> bool {
        if self.written.chars().count() < MIN_IDENTIFIER_LEN {
            return false;
        }
        if self.components.len() == 1 && self.operator.is_none() {
            return !COMMON_WORDS.contains(&self.components[0].to_ascii_lowercase().as_str());
        }
        true
    }

    /// Хвост из двух последних компонент.
    fn needle(&self) -> String {
        let n = self.components.len();
        self.components[n.saturating_sub(2)..].join("::")
    }

    fn display(&self) -> String {
        self.written.clone()
    }
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

/// `->` и `.` приводятся к `::`: разделители равноценны.
fn normalize_separators(text: &str) -> String {
    static SEP: OnceLock<Regex> = OnceLock::new();
    SEP.get_or_init(|| Regex::new(r"->|\.").expect("separator regex")).replace_all(text, "::").into_owned()
}

/// Пробелы схлопываются и остаются только между двумя идентификаторами:
/// `operator = ( const char *v )` и `operator=(const char*v)` — одно и то же.
fn compact(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        if !chars[i].is_whitespace() {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        while chars.get(i).is_some_and(|c| c.is_whitespace()) {
            i += 1;
        }
        if out.chars().next_back().is_some_and(is_ident_char) && chars.get(i).is_some_and(|c| is_ident_char(*c)) {
            out.push(' ');
        }
    }
    out
}

/// Подстрока на границах идентификатора.
fn contains_word(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.match_indices(needle).any(|(start, found)| {
        let before = haystack[..start].chars().next_back();
        let after = haystack[start + found.len()..].chars().next();
        let left = !needle.starts_with(is_ident_char) || !before.is_some_and(is_ident_char);
        let right = !needle.ends_with(is_ident_char) || !after.is_some_and(is_ident_char);
        left && right
    })
}

/// Имена, названные замечанием: в обратных кавычках и `subject` — любые,
/// в прозе — только квалифицированные и перегрузки.
fn candidates(prose: &str, subject: &[String]) -> Vec<Candidate> {
    let mut found: Vec<Candidate> = Vec::new();
    let mut push = |candidate: Candidate| {
        if !found.iter().any(|c| c.written == candidate.written) {
            found.push(candidate);
        }
    };
    for (index, part) in prose.split('`').enumerate() {
        let quoted = index % 2 == 1;
        for candidate in scan_names(part) {
            if quoted || candidate.components.len() > 1 || candidate.operator.is_some() {
                push(candidate);
            }
        }
    }
    for item in subject {
        for candidate in scan_names(item) {
            push(candidate);
        }
    }
    found
}

fn scan_names(text: &str) -> Vec<Candidate> {
    let chars: Vec<char> = text.chars().collect();
    let mut found = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if !is_ident_start(chars[i]) || (i > 0 && is_ident_char(chars[i - 1])) {
            i += 1;
            continue;
        }
        let start = i;
        let (mut components, mut field_access) = (vec![read_ident(&chars, &mut i)], false);
        loop {
            let (skip, access) = match (chars.get(i), chars.get(i + 1)) {
                (Some(':'), Some(':')) => (2, false),
                (Some('-'), Some('>')) => (2, true),
                (Some('.'), _) => (1, true),
                _ => break,
            };
            if !chars.get(i + skip).is_some_and(|c| is_ident_start(*c)) {
                break;
            }
            i += skip;
            field_access = access;
            components.push(read_ident(&chars, &mut i));
        }
        let mut operator = None;
        if components.last().is_some_and(|c| c == "operator") {
            let mut symbol = String::new();
            while chars.get(i).is_some_and(|c| "=+-*/%<>!&|^~[]".contains(*c)) {
                symbol.push(chars[i]);
                i += 1;
            }
            if symbol.is_empty() && chars.get(i) == Some(&'(') && chars.get(i + 1) == Some(&')') {
                symbol.push_str("()");
                i += 2;
            }
            if !symbol.is_empty() {
                let mut signature = format!("operator{symbol}");
                if chars.get(i) == Some(&'(') {
                    let params: String = chars[i + 1..].iter().take(80).take_while(|c| **c != ')').collect();
                    i += params.chars().count() + 2;
                    signature.push('(');
                    signature.push_str(&params);
                    field_access = false;
                }
                operator = Some(compact(&signature));
                let last = components.len() - 1;
                components[last] = "operator".into();
            }
        }
        let written: String = chars[start..i.min(chars.len())].iter().collect();
        let adjacent_path = (start > 0 && matches!(chars[start - 1], '/' | '\\'))
            || chars.get(i).is_some_and(|c| matches!(c, '/' | '\\'));
        let file_like = components.len() > 1
            && field_access
            && components.last().is_some_and(|c| NON_CODE_SUFFIXES.contains(&c.to_ascii_lowercase().as_str()));
        if !adjacent_path && !file_like {
            found.push(Candidate { components, field_access, operator, written });
        }
    }
    found
}

fn read_ident(chars: &[char], i: &mut usize) -> String {
    let start = *i;
    while chars.get(*i).is_some_and(|c| is_ident_char(*c)) {
        *i += 1;
    }
    chars[start..*i].iter().collect()
}

// ───────────────────────── утверждения о типе ─────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TypeWord {
    Numeric,
    Enum,
    String,
    Pointer,
}

#[derive(Debug)]
struct TypeClaim {
    field: String,
    /// Утверждение о прежнем состоянии: подтверждает только база MR.
    past: bool,
    words: BTreeSet<TypeWord>,
}

fn sentences(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut parts = vec![String::new()];
    for (i, c) in chars.iter().enumerate() {
        let terminator = match c {
            '\n' | ';' => true,
            '.' | '!' | '?' => chars.get(i + 1).is_none_or(|next| next.is_whitespace()),
            _ => false,
        };
        if terminator {
            parts.push(String::new());
        } else {
            parts.last_mut().expect("sentence").push(*c);
        }
    }
    parts
}

fn type_claims(prose: &str) -> Vec<TypeClaim> {
    let mut claims: Vec<TypeClaim> = Vec::new();
    for sentence in sentences(prose) {
        let words = type_words(&sentence);
        if words.is_empty() {
            continue;
        }
        let past = is_past(&sentence);
        for candidate in scan_names(&sentence) {
            if !(candidate.components.len() > 1 && candidate.field_access && candidate.operator.is_none()) {
                continue;
            }
            let field = candidate.components.last().expect("component").clone();
            match claims.iter_mut().find(|c| c.field == field && c.past == past) {
                Some(existing) => existing.words.extend(words.iter().copied()),
                None => claims.push(TypeClaim { field, past, words: words.clone() }),
            }
        }
    }
    claims
}

fn is_past(sentence: &str) -> bool {
    static PAST: OnceLock<Regex> = OnceLock::new();
    PAST.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[^\p{L}\p{N}_])(?:ранее|раньше|прежн\p{L}*|был[аои]?|previously|was|were)(?:$|[^\p{L}\p{N}_])")
            .expect("past regex")
    })
    .is_match(sentence)
}

/// Слова-типы — закрытый список. `int`/`enum` только целым словом; «строка» —
/// не номер строки.
fn type_words(sentence: &str) -> BTreeSet<TypeWord> {
    static WORDS: OnceLock<Vec<(TypeWord, Regex)>> = OnceLock::new();
    static LINE: OnceLock<Regex> = OnceLock::new();
    let words = WORDS.get_or_init(|| {
        let word = |pattern: &str| Regex::new(&format!(r"(?i)(?:^|[^\p{{L}}\p{{N}}_])(?:{pattern})")).expect("type regex");
        vec![
            (TypeWord::Numeric, word(r"int(?:$|[^\p{L}\p{N}_])|числов\p{L}*|целочисленн\p{L}*|integer(?:$|[^\p{L}\p{N}_])|numeric(?:$|[^\p{L}\p{N}_])")),
            (TypeWord::Enum, word(r"enum(?:$|[^\p{L}\p{N}_])|перечислен\p{L}*|enumeration(?:$|[^\p{L}\p{N}_])")),
            (TypeWord::String, word(r"строков\p{L}*|string(?:$|[^\p{L}\p{N}_])")),
            (TypeWord::Pointer, word(r"указател\p{L}*|pointer(?:$|[^\p{L}\p{N}_])")),
        ]
    });
    let mut found: BTreeSet<TypeWord> =
        words.iter().filter(|(_, re)| re.is_match(sentence)).map(|(w, _)| *w).collect();
    // «Строка» как тип, а не номер строки: «в строке 1558», «на строке», «строки 10–20».
    let line = LINE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[^\p{L}\p{N}_])(?P<prep>(?:в|на|по|до|после|перед|с|со|из|к|от|у|над)\s+)?строк(?P<end>[аиуеой]|ами|ах)?(?P<tail>\s+\d)?").expect("line regex")
    });
    for hit in line.captures_iter(sentence) {
        let Some(end) = hit.name("end") else { continue };
        let numbered = hit.name("tail").is_some();
        let positional = hit.name("prep").is_some() || end.as_str() == "е";
        if !numbered && !positional {
            found.insert(TypeWord::String);
        }
    }
    found
}

/// Подтверждает ли определение утверждение. `Err` — причина для модели.
fn claim_supported(claim: &TypeClaim, definitions: &[DefinitionText]) -> Result<(), String> {
    let field = &claim.field;
    let side = if claim.past { "на базе MR (`side: base`, ref = base_sha)" } else { "в прочитанном" };
    let mut contradicted: Option<String> = None;
    let mut found = false;
    for definition in definitions {
        if !is_cpp(&definition.path) {
            continue;
        }
        let relevant = if claim.past { definition.side == DefSide::Base } else { definition.side != DefSide::Base };
        if !relevant {
            continue;
        }
        for declaration in field_declarations(&definition.text, field) {
            found = true;
            match declaration.contradicts(&claim.words) {
                None => return Ok(()),
                Some(why) => contradicted = Some(why),
            }
        }
    }
    Err(match contradicted {
        Some(why) if found => format!("утверждение о типе поля `{field}` противоречит объявлению: {why}"),
        _ => format!(
            "утверждение о типе поля `{field}`: {side} нет определения типа (struct/class/enum) с этим полем в теле"
        ),
    })
}

#[derive(Debug)]
struct FieldDeclaration {
    /// Текст перед именем поля: тип и спецификаторы.
    prefix: String,
    array: bool,
    in_enum: bool,
}

impl FieldDeclaration {
    fn is_string(&self) -> bool {
        static STRING: OnceLock<Regex> = OnceLock::new();
        static CHAR: OnceLock<Regex> = OnceLock::new();
        let string = STRING.get_or_init(|| Regex::new(r"\b(?:basic_)?(?:w|u8|u16|u32)?string(?:_view)?\b").expect("string regex"));
        let chars = CHAR.get_or_init(|| Regex::new(r"\b(?:w|char16_|char32_)?char(?:8_t|16_t|32_t)?\b").expect("char regex"));
        string.is_match(&self.prefix) || (chars.is_match(&self.prefix) && (self.array || self.prefix.contains('*')))
    }

    fn is_numeric(&self) -> bool {
        static NUMERIC: OnceLock<Regex> = OnceLock::new();
        let numeric = NUMERIC.get_or_init(|| {
            Regex::new(r"\b(?:u?int(?:8|16|32|64)?(?:_t)?|short|long|unsigned|signed|size_t|ssize_t|double|float|bool|enum)\b").expect("numeric regex")
        });
        !self.in_enum && !self.is_string() && !self.prefix.contains('*') && numeric.is_match(&self.prefix)
    }

    /// Ясное противоречие: поле строка, а утверждение «числовое/перечисление», и наоборот.
    fn contradicts(&self, words: &BTreeSet<TypeWord>) -> Option<String> {
        let numberish = words.contains(&TypeWord::Numeric) || words.contains(&TypeWord::Enum);
        if self.is_string() && numberish && !words.contains(&TypeWord::String) {
            return Some(format!("поле объявлено строкой (`{}`)", self.prefix));
        }
        if self.is_numeric() && words.contains(&TypeWord::String) && !numberish {
            return Some(format!("поле объявлено числовым (`{}`)", self.prefix));
        }
        None
    }
}

fn strip_comments(text: &str) -> String {
    static BLOCK: OnceLock<Regex> = OnceLock::new();
    static LINE: OnceLock<Regex> = OnceLock::new();
    let block = BLOCK.get_or_init(|| Regex::new(r"(?s)/\*.*?\*/").expect("block comment"));
    let line = LINE.get_or_init(|| Regex::new(r"(?m)//.*$").expect("line comment"));
    line.replace_all(&block.replace_all(text, " "), "").into_owned()
}

/// Тела определений типов: `struct|class|union|enum [class] Имя … {тело}`.
/// Не определения: упоминание имени, параметр шаблона, предварительное
/// объявление `class Widget;`, переменная `struct tm *t = …`.
fn type_bodies(text: &str) -> Vec<(String, bool)> {
    static HEAD: OnceLock<Regex> = OnceLock::new();
    static ATTRS: OnceLock<Regex> = OnceLock::new();
    let head = HEAD.get_or_init(|| {
        Regex::new(r"(?m)^[ \t]*(?:template\s*<[^;{}]*>\s*)?(?:typedef\s+)?(struct|class|union|enum)\b(?:[ \t]+(?:class|struct)\b)?")
            .expect("type head regex")
    });
    let attrs = ATTRS.get_or_init(|| Regex::new(r"^\s*(?:\[\[[^\]]*\]\]|alignas\s*\([^)]*\))\s*").expect("attribute regex"));
    let mut bodies = Vec::new();
    for hit in head.captures_iter(text) {
        let end = hit.get(0).expect("match").end();
        let is_enum = &hit[1] == "enum";
        let mut rest = &text[end..];
        while let Some(attr) = attrs.find(rest) {
            rest = &rest[attr.end()..];
        }
        // Имена (и макрос экспорта, и `final`): не больше трёх подряд.
        let mut idents = 0;
        loop {
            let trimmed = rest.trim_start();
            let len = trimmed.chars().take_while(|c| is_ident_char(*c)).count();
            if len == 0 || !is_ident_start(trimmed.chars().next().expect("char")) || idents == 3 {
                rest = trimmed;
                break;
            }
            rest = &trimmed[len..];
            idents += 1;
        }
        let open = match rest.chars().next() {
            Some('{') => Some(0),
            Some(':') if !rest.starts_with("::") => {
                let window: String = rest.chars().take(400).collect();
                match (window.find('{'), window.find(';')) {
                    (Some(brace), Some(semicolon)) if brace < semicolon => Some(brace),
                    (Some(brace), None) => Some(brace),
                    _ => None,
                }
            }
            _ => None,
        };
        let Some(open) = open else { continue };
        let inner = &rest[open + 1..];
        let mut depth = 1usize;
        let mut close = inner.len();
        for (offset, c) in inner.char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = offset;
                        break;
                    }
                }
                _ => {}
            }
        }
        bodies.push((inner[..close].to_owned(), is_enum));
    }
    bodies
}

/// Объявления поля `field` в телах определений типов.
fn field_declarations(text: &str, field: &str) -> Vec<FieldDeclaration> {
    const NOT_DECLARATIONS: &[&str] = &["return", "goto", "throw", "delete", "else", "case", "using", "new", "co_return"];
    let mut found = Vec::new();
    for (body, in_enum) in type_bodies(&strip_comments(text)) {
        for (start, _) in body.match_indices(field) {
            let end = start + field.len();
            let before = body[..start].chars().next_back();
            let after = body[end..].chars().next();
            if before.is_some_and(is_ident_char) || after.is_some_and(is_ident_char) {
                continue;
            }
            // Обращение через `.`, `->` или `::` — не объявление.
            let head = body[..start].trim_end();
            if head.ends_with('.') || head.ends_with("->") || head.ends_with("::") {
                continue;
            }
            let tail = body[end..].trim_start_matches([' ', '\t']);
            let next = tail.chars().next();
            let declared = match next {
                None | Some(';' | '=' | '[' | ',' | '{' | '\n' | '\r') => true,
                Some(':') => !tail.starts_with("::"),
                _ => false,
            };
            if !declared {
                continue;
            }
            let statement_start = body[..start].rfind([';', '{', '}', '\n']).map_or(0, |i| i + 1);
            let prefix = body[statement_start..start].trim();
            if in_enum {
                if prefix.is_empty() {
                    found.push(FieldDeclaration { prefix: String::new(), array: false, in_enum });
                }
                continue;
            }
            let first = prefix.split_whitespace().next().unwrap_or_default();
            let ends_like_type = prefix.chars().next_back().is_some_and(|c| is_ident_char(c) || "*&>]".contains(c));
            if prefix.is_empty()
                || prefix.contains(['=', '(', ')'])
                || NOT_DECLARATIONS.contains(&first)
                || !ends_like_type
            {
                continue;
            }
            found.push(FieldDeclaration { prefix: prefix.to_owned(), array: next == Some('['), in_enum });
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(text: &str, seen: &[&str], definitions: Vec<DefinitionText>) -> Assessment {
        let texts = Texts::from_parts(seen.iter().map(|s| (*s).to_owned()).collect(), definitions);
        assess("src/widget.cpp", "", text, &[], &texts)
    }

    /// Порог и список общих слов — константы, а не числа в коде.
    #[test]
    fn short_and_common_identifiers_are_not_checked() {
        assert_eq!(MIN_IDENTIFIER_LEN, 4);
        for word in ["true", "nullptr", "string", "value", "error"] {
            assert!(COMMON_WORDS.contains(&word), "{word}");
            assert!(run(&format!("вызов `{word}` странный"), &[], vec![]).reasons.is_empty(), "{word}");
        }
        assert!(run("поле `a.b` странное", &[], vec![]).reasons.is_empty());
        assert!(run("`Widget2` не найден", &[], vec![]).reasons.len() == 1);
    }

    #[test]
    fn qualified_names_match_whole_with_equivalent_separators() {
        let seen = ["dst->kind = src.kind;\nNs::Widget::method();"];
        assert!(run("`dst.kind` и `src->kind` копируются", &seen, vec![]).reasons.is_empty());
        assert!(run("`Widget::method` вызывается", &seen, vec![]).reasons.is_empty());
        assert!(run("`Ns::Widget::method` вызывается", &seen, vec![]).reasons.is_empty());
        // Части по одиночке не засчитываются: `Widget` и `method` есть, `Widget::other` нет.
        assert!(!run("`Widget::other` вызывается", &["Widget w; method();"], vec![]).reasons.is_empty());
        assert!(!run("`Widget.method` вызывается", &["Widget w; method();"], vec![]).reasons.is_empty());
    }

    #[test]
    fn overloads_are_matched_by_signature_ignoring_whitespace() {
        let seen = ["text_buf &text_buf::operator = ( const char *v );"];
        assert!(!run("копирует `text_buf::operator=(int)`", &seen, vec![]).reasons.is_empty());
        assert!(run("копирует `text_buf::operator=(const char*)`", &seen, vec![]).reasons.is_empty());
        let integer = ["text_buf& text_buf::operator=(int v);"];
        assert!(run("копирует text_buf::operator=(int)", &integer, vec![]).reasons.is_empty());
        let wider = ["text_buf& text_buf::operator=(int64_t v);"];
        assert!(!run("копирует text_buf::operator=(int)", &wider, vec![]).reasons.is_empty());
    }

    #[test]
    fn file_names_and_paths_are_not_identifiers() {
        assert!(run("см. `config.yaml` и `agent/src/tools.rs`, example.org", &[], vec![]).reasons.is_empty());
    }

    #[test]
    fn type_words_are_a_closed_list() {
        let words = |s: &str| type_words(s);
        assert!(words("point print into").is_empty());
        assert!(words("это int").contains(&TypeWord::Numeric));
        assert!(words("enum class").contains(&TypeWord::Enum));
        assert!(words("поле строковое").contains(&TypeWord::String));
        assert!(words("kind — строка").contains(&TypeWord::String));
        assert!(words("в строке 1558 копируется").is_empty());
        assert!(words("на строке копируется").is_empty());
        assert!(words("строки 10–20 копируются").is_empty());
        assert!(words("указатель").contains(&TypeWord::Pointer));
    }

    #[test]
    fn definitions_are_found_without_traps() {
        let traps = "template <class Status, class Widget>\nvoid f();\nclass Widget;\nstruct tm *t = nullptr;\nstruct Widget w;\nvoid g(const Ns::Widget &src) { kind; }\n";
        assert!(type_bodies(traps).is_empty());
        assert_eq!(type_bodies("enum class Widget : int {\n kind,\n};\n").len(), 1);
        assert_eq!(type_bodies("struct Widget\n{\n  int kind;\n};\n").len(), 1);
        assert_eq!(type_bodies("template <class T>\nstruct Widget final : Base {\n  int kind;\n};\n").len(), 1);
        assert!(field_declarations("struct Widget {\n Kind kind_;\n};\n", "kind").is_empty());
        assert_eq!(field_declarations("struct Widget {\n Kind kind;\n};\n", "kind").len(), 1);
        assert_eq!(field_declarations("enum class Widget {\n kind,\n other\n};\n", "kind").len(), 1);
    }
}
