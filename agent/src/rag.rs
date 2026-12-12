//! Подключаемые индексы знаний (`agr:rag`): справка, которую ревьювер ищет
//! инструментом `lookup`, а не получает в промпте.
//!
//! Индекс — один бинарный файл формата `BDRAG1` (собирает
//! `scripts/build_rag_index.py` из JSON-корпуса): строковый пул, таблица
//! документов и инвертированный индекс по словам. Поиск лексический, без
//! эмбеддингов. Файл открывается через `mmap` и после простоя выгружается;
//! в репозиторий индексы не входят — их пути задаёт секция `rag` конфига.
//!
//! Ответ [`Rag::lookup`] — до трёх сниппетов вокруг совпадений, суммарно не
//! длиннее ~4k символов: модели не отдаются целые карточки. Справка опережает
//! блоки файлов, имя файла открывает манифест, точный ID — сам блок; `C++`
//! ищется как `cpp`.
//!
//! Выдача — справка по ревизии, на которой собран корпус, а не код проверяемого
//! MR: ответ об этом предупреждает, а `fact` по-прежнему требует прочитанной
//! строки.
//!
//! Индекс не доверяется: при открытии границы всех таблиц проверяются, битый
//! файл даёт ошибку в статусе, а не панику. Файл должен оставаться неизменным,
//! пока открыт (`mmap`): обновляйте его заменой файла, а не дозаписью.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Deserialize;

const MAGIC: &[u8; 8] = b"BDRAG1\0\0";
const VERSION: u32 = 1;
/// Через сколько простоя индекс выгружается из памяти.
const IDLE: Duration = Duration::from_secs(180);
/// Сколько разных документов в одном ответе.
const TOP_N: usize = 3;
/// Потолок символов всего ответа.
pub const RESULT_CHARS: usize = 4_000;
/// Окно сниппета вокруг совпадения в теле документа.
const SNIPPET_CHARS: usize = 700;
const HEADER: usize = 8 + 4 * 7;
const DOC_SIZE: usize = 28;
/// Слов запроса мало, чтобы открыть карточку лога: они есть почти в каждой строке.
const LOG_STOP: &[&str] = &["error", "failed", "request", "message"];

/// Подключённый индекс в конфиге агента.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RagConfig {
    /// Имя для модели и веб-интерфейса: `lookup(rag: "имя")`.
    pub name: String,
    /// Файл индекса `BDRAG1`.
    pub index: PathBuf,
    /// Что в нём лежит и к какой ревизии привязано: показывается модели.
    #[serde(default)]
    pub description: String,
}

/// Состояние индекса для веб-интерфейса.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RagInfo {
    pub name: String,
    pub description: String,
    /// Имя файла без каталога.
    pub file: String,
    pub sources: Vec<String>,
    pub docs: u32,
    pub bytes: u64,
    /// Причина, по которой индекс недоступен.
    pub error: Option<String>,
}

/// Итог одного обращения: текст для модели и то, что попадает в статистику.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup {
    pub text: String,
    /// Сколько документов вошло в ответ.
    pub results: usize,
    /// Имена индексов, которые искались.
    pub searched: Vec<String>,
    /// Из каких индексов пришли документы.
    pub hit: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
struct Header {
    n_sources: u32,
    n_docs: u32,
    n_tokens: u32,
    strings_off: u32,
    docs_off: u32,
    inverted_off: u32,
}

struct Mapped {
    bytes: memmap2::Mmap,
    header: Header,
    /// Смещение каждого токена в инвертированной таблице.
    tokens: Vec<usize>,
    last_used: Instant,
}

struct Entry {
    config: RagConfig,
    state: Mutex<Option<Mapped>>,
}

/// Набор подключённых индексов.
#[derive(Default)]
pub struct Rag {
    entries: Vec<Entry>,
}

impl Rag {
    pub fn open(configs: &[RagConfig]) -> Self {
        Self {
            entries: configs
                .iter()
                .map(|config| Entry { config: config.clone(), state: Mutex::new(None) })
                .collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn names(&self) -> Vec<&str> {
        self.entries.iter().map(|e| e.config.name.as_str()).collect()
    }

    /// Список для веб-интерфейса и описания инструмента. Индекс не открывается
    /// заново, если уже в памяти; битый файл — `error`, а не отказ.
    pub fn list(&self) -> Vec<RagInfo> {
        self.entries
            .iter()
            .map(|entry| {
                let mut info = RagInfo {
                    name: entry.config.name.clone(),
                    description: entry.config.description.clone(),
                    file: entry.config.index.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default(),
                    sources: Vec::new(),
                    docs: 0,
                    bytes: std::fs::metadata(&entry.config.index).map(|m| m.len()).unwrap_or(0),
                    error: None,
                };
                let mut guard = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                match ensure_mapped(&entry.config.index, &mut guard) {
                    Ok(mapped) => {
                        let bytes: &[u8] = &mapped.bytes;
                        info.docs = mapped.header.n_docs;
                        info.sources = (0..mapped.header.n_sources)
                            .map(|id| source_name(bytes, &mapped.header, id).to_owned())
                            .collect();
                    }
                    Err(error) => info.error = Some(error),
                }
                info
            })
            .collect()
    }

    /// Поиск по всем индексам или по одному (`rag`), опционально по корпусу
    /// внутри индекса (`source`). Документы разных индексов сливаются по счёту.
    pub fn lookup(&self, query: &str, rag: Option<&str>, source: Option<&str>) -> Result<Lookup, String> {
        let query = query.trim();
        if query.is_empty() {
            return Err("нужен query — что искать".into());
        }
        let selected: Vec<&Entry> = match rag.filter(|r| !r.is_empty()) {
            Some(name) => {
                let found: Vec<_> = self.entries.iter().filter(|e| e.config.name == name).collect();
                if found.is_empty() {
                    return Err(format!("неизвестный rag «{name}». Доступны: {}", self.names().join(", ")));
                }
                found
            }
            None => self.entries.iter().collect(),
        };
        let source = source.filter(|s| !s.is_empty());
        let mut hits: Vec<(u32, String, String)> = Vec::new();
        let mut errors = Vec::new();
        let mut unknown_source = 0;
        for entry in &selected {
            let mut guard = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            match ensure_mapped(&entry.config.index, &mut guard) {
                Ok(mapped) => match search(mapped, query, source) {
                    Ok(found) => hits.extend(found.into_iter().map(|(score, label, text)| (score, entry.config.name.clone(), render(&label, source, &text)))),
                    Err(Skip::UnknownSource) => unknown_source += 1,
                },
                Err(error) => errors.push(format!("{}: {error}", entry.config.name)),
            }
        }
        if unknown_source == selected.len() && !selected.is_empty() {
            if let Some(source) = source {
                return Err(format!("неизвестный source «{source}» ни в одном из индексов"));
            }
        }
        if hits.is_empty() && errors.len() == selected.len() && !errors.is_empty() {
            return Err(format!("индекс знаний недоступен: {}", errors.join("; ")));
        }
        hits.sort_by_key(|hit| std::cmp::Reverse(hit.0));
        let mut text = String::new();
        let mut used = 0;
        let mut hit: Vec<String> = Vec::new();
        for (_, name, piece) in hits.into_iter().take(TOP_N) {
            if text.chars().count() + 80 > RESULT_CHARS {
                break;
            }
            if used > 0 {
                text.push_str("\n---\n\n");
            }
            if selected.len() > 1 {
                text.push_str(&format!("({name}) "));
            }
            text.push_str(&piece);
            if !text.ends_with('\n') {
                text.push('\n');
            }
            used += 1;
            if !hit.contains(&name) {
                hit.push(name);
            }
        }
        if text.chars().count() > RESULT_CHARS {
            text = text.chars().take(RESULT_CHARS).collect::<String>() + "…";
        }
        if used == 0 {
            text = format!("в знаниях ничего не нашлось по «{query}»");
        }
        for error in &errors {
            text.push_str(&format!("\n[индекс недоступен: {error}]"));
        }
        Ok(Lookup { text, results: used, searched: selected.iter().map(|e| e.config.name.clone()).collect(), hit })
    }
}

fn render(label: &str, source: Option<&str>, text: &str) -> String {
    if source.is_none() {
        format!("[{label}] {text}")
    } else {
        text.to_owned()
    }
}

enum Skip {
    UnknownSource,
}

fn parse_header(bytes: &[u8]) -> Result<Header, String> {
    if bytes.len() < HEADER {
        return Err("индекс слишком короткий".into());
    }
    if &bytes[..8] != MAGIC {
        return Err("неверный magic (нужен BDRAG1)".into());
    }
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"));
    if word(8) != VERSION {
        return Err(format!("версия индекса {}, нужна {VERSION}", word(8)));
    }
    let header = Header {
        n_sources: word(12),
        n_docs: word(16),
        n_tokens: word(20),
        strings_off: word(24),
        docs_off: word(28),
        inverted_off: word(32),
    };
    let len = bytes.len();
    let sources_end = HEADER.checked_add(header.n_sources as usize * 8).ok_or("переполнение таблицы корпусов")?;
    let docs_end = (header.docs_off as usize)
        .checked_add(header.n_docs as usize * DOC_SIZE)
        .ok_or("переполнение таблицы документов")?;
    if sources_end > header.strings_off as usize
        || header.strings_off > header.docs_off
        || docs_end > header.inverted_off as usize
        || header.inverted_off as usize > len
    {
        return Err("границы таблиц индекса не сходятся".into());
    }
    Ok(header)
}

/// Смещения токенов; проверяет, что все postings лежат внутри файла.
fn token_offsets(bytes: &[u8], header: &Header) -> Result<Vec<usize>, String> {
    let mut offsets = Vec::with_capacity(header.n_tokens as usize);
    let mut at = header.inverted_off as usize;
    for _ in 0..header.n_tokens {
        let head = bytes.get(at..at + 12).ok_or("инвертированный индекс обрезан")?;
        let n = u32::from_le_bytes(head[8..12].try_into().expect("4 bytes")) as usize;
        offsets.push(at);
        at = n
            .checked_mul(4)
            .and_then(|size| at.checked_add(12 + size))
            .filter(|end| *end <= bytes.len())
            .ok_or("postings выходят за файл")?;
    }
    Ok(offsets)
}

/// Ошибки показываются в веб-интерфейсе и модели: каталог на диске не раскрывается.
fn open_mapped(path: &Path) -> Result<Mapped, String> {
    let name = path.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
    let file = std::fs::File::open(path).map_err(|e| format!("{name}: {}", e.kind()))?;
    // SAFETY: файл только читается; изменять его на месте нельзя (см. `//!`).
    let bytes = unsafe { memmap2::Mmap::map(&file) }.map_err(|e| format!("{name}: {}", e.kind()))?;
    let header = parse_header(&bytes)?;
    let tokens = token_offsets(&bytes, &header)?;
    Ok(Mapped { bytes, header, tokens, last_used: Instant::now() })
}

fn ensure_mapped<'a>(path: &Path, guard: &'a mut Option<Mapped>) -> Result<&'a Mapped, String> {
    if guard.as_ref().is_some_and(|m| m.last_used.elapsed() >= IDLE) {
        *guard = None;
    }
    if guard.is_none() {
        *guard = Some(open_mapped(path)?);
    }
    let mapped = guard.as_mut().expect("mapped");
    mapped.last_used = Instant::now();
    Ok(mapped)
}

fn word_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
}

fn pool_str<'a>(bytes: &'a [u8], h: &Header, off: u32, len: u32) -> &'a str {
    let start = h.strings_off as usize + off as usize;
    let end = start + len as usize;
    if end > h.docs_off as usize {
        return "";
    }
    std::str::from_utf8(&bytes[start..end]).unwrap_or("")
}

fn source_name<'a>(bytes: &'a [u8], h: &Header, id: u32) -> &'a str {
    if id >= h.n_sources {
        return "";
    }
    let base = HEADER + id as usize * 8;
    pool_str(bytes, h, word_at(bytes, base), word_at(bytes, base + 4))
}

fn source_id(bytes: &[u8], h: &Header, name: &str) -> Option<u32> {
    (0..h.n_sources).find(|id| source_name(bytes, h, *id) == name)
}

struct DocView<'a> {
    source_id: u32,
    title: &'a str,
    keywords: &'a str,
    body: &'a str,
}

fn doc_at<'a>(bytes: &'a [u8], h: &Header, i: u32) -> DocView<'a> {
    let base = h.docs_off as usize + i as usize * DOC_SIZE;
    let read = |offset: usize| word_at(bytes, base + offset);
    DocView {
        source_id: read(0),
        title: pool_str(bytes, h, read(4), read(8)),
        keywords: pool_str(bytes, h, read(12), read(16)),
        body: pool_str(bytes, h, read(20), read(24)),
    }
}

fn tokenize(query: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let flush = |current: &mut String, out: &mut Vec<String>| {
        if current.is_empty() {
            return;
        }
        let token = std::mem::take(current);
        if token.chars().count() < 2 && !token.chars().all(|c| c.is_ascii_digit()) {
            return;
        }
        out.push(token);
    };
    for c in query.to_lowercase().replace("c++", "cpp").chars() {
        if c.is_alphanumeric() || c == '_' {
            current.push(c);
        } else {
            flush(&mut current, &mut out);
        }
    }
    flush(&mut current, &mut out);
    out
}

/// Карточка строки лога: ключевые слова начинаются с маркера сборщика.
fn is_log_card(keywords: &str) -> bool {
    keywords.split_whitespace().next().is_some_and(|marker| marker.starts_with("__") && marker.ends_with("log"))
}

/// Слово запроса встречается в шаблоне сообщения (заголовок карточки лога).
fn opens_log_template(title: &str, tokens: &[String]) -> bool {
    let title = title.to_lowercase();
    tokens
        .iter()
        .any(|t| t.chars().count() >= 4 && !LOG_STOP.contains(&t.as_str()) && title.contains(t.as_str()))
}

/// Значимые слова шаблона есть в запросе; поля форматирования не участвуют.
fn literal_log_match(title: &str, tokens: &[String]) -> bool {
    let mut field = false;
    let literal: String = title
        .chars()
        .filter(|c| match c {
            '{' => {
                field = true;
                true
            }
            '}' => {
                field = false;
                true
            }
            _ => !field,
        })
        .collect();
    let words: Vec<_> = tokenize(&literal).into_iter().filter(|w| w.chars().count() >= 3).collect();
    let query_words: Vec<_> = tokens.iter().filter(|w| w.chars().count() >= 3).collect();
    !words.is_empty()
        && (words.iter().all(|w| tokens.contains(w))
            || query_words.len() >= 2 && words.iter().take(query_words.len()).eq(query_words.iter().copied()))
}

/// Точный ID открывает документ, имя файла — манифест; общие вопросы — справку.
fn document_score(d: &DocView<'_>, query: &str, tokens: &[String], score: u32) -> u32 {
    if query.to_lowercase() == d.title.to_lowercase() {
        return score + 1_000_000;
    }
    let markers: Vec<_> = d.keywords.split_whitespace().collect();
    if markers.contains(&"__rag_fragment") {
        return (score / 16).max(1);
    }
    if markers.contains(&"__rag_manifest") {
        if let Some(filename) = markers.iter().find_map(|word| word.strip_prefix("__rag_file=")) {
            let name = filename.rsplit('/').next().unwrap_or(filename).to_lowercase();
            if query.to_lowercase().contains(&name) {
                return score * 6;
            }
        }
        return (score / 4).max(1);
    }
    if is_log_card(d.keywords) {
        return if literal_log_match(d.title, tokens) { score * 4 } else { (score / 8).max(1) };
    }
    score
}

fn postings<'a>(mapped: &'a Mapped, token: &str) -> &'a [u8] {
    let bytes: &[u8] = &mapped.bytes;
    let h = &mapped.header;
    let (mut lo, mut hi) = (0usize, mapped.tokens.len());
    while lo < hi {
        let mid = (lo + hi) / 2;
        let at = mapped.tokens[mid];
        let found = pool_str(bytes, h, word_at(bytes, at), word_at(bytes, at + 4));
        match found.cmp(token) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => {
                let n = word_at(bytes, at + 8) as usize;
                return &bytes[at + 12..at + 12 + n * 4];
            }
        }
    }
    &[]
}

/// Кусок тела вокруг первого совпадения значимого слова; иначе — начало.
fn snippet(body: &str, tokens: &[String], budget: usize) -> String {
    let chars: Vec<char> = body.chars().collect();
    if chars.len() <= budget {
        return body.to_string();
    }
    let lower = body.to_lowercase();
    let mut center = 0usize;
    for token in tokens.iter().filter(|t| t.chars().count() >= 3) {
        if let Some(byte) = lower.find(token.as_str()) {
            center = lower[..byte].chars().count();
            break;
        }
    }
    let start = center.saturating_sub(budget / 2);
    let end = (start + budget).min(chars.len());
    let start = end.saturating_sub(budget);
    let mut piece: String = chars[start..end].iter().collect();
    if start > 0 {
        piece.insert(0, '…');
    }
    if end < chars.len() {
        piece.push('…');
    }
    piece
}

/// Документы одного индекса по убыванию счёта: счёт, корпус, сниппет.
fn search(mapped: &Mapped, query: &str, source: Option<&str>) -> Result<Vec<(u32, String, String)>, Skip> {
    let bytes: &[u8] = &mapped.bytes;
    let h = &mapped.header;
    let filter = match source {
        Some(name) => Some(source_id(bytes, h, name).ok_or(Skip::UnknownSource)?),
        None => None,
    };
    let tokens = tokenize(query);
    if tokens.is_empty() {
        return Ok(Vec::new());
    }
    let mut scores: HashMap<u32, u32> = HashMap::new();
    for token in &tokens {
        for chunk in postings(mapped, token).as_chunks::<4>().0 {
            let doc = u32::from_le_bytes(*chunk);
            if doc >= h.n_docs {
                continue;
            }
            let d = doc_at(bytes, h, doc);
            if filter.is_some_and(|sid| d.source_id != sid) {
                continue;
            }
            // В общем поиске карточка лога открывается только словом из шаблона:
            // иначе вопрос про устройство системы цепляет пояснение в её теле.
            if filter.is_none() && is_log_card(d.keywords) && !opens_log_template(d.title, &tokens) {
                continue;
            }
            *scores.entry(doc).or_insert(0) += 1;
        }
    }
    let lowered = query.to_lowercase();
    let mut ranked: Vec<(u32, u32)> = scores
        .into_iter()
        .map(|(doc, hits)| {
            let d = doc_at(bytes, h, doc);
            let hay = format!("{} {}", d.title, d.keywords).to_lowercase();
            let mut score = hits * 10;
            if hay.contains(&lowered) {
                score += 100;
            }
            for token in &tokens {
                if token.chars().count() >= 4 && hay.contains(token.as_str()) {
                    score += 25;
                }
            }
            // Длинные тела штрафуются, чтобы не выигрывали «простыни» с частыми словами.
            let len = d.body.chars().count().max(1) as u32;
            let denominator = f64::from(1 + len / 200).log2().max(1.0);
            let score = (f64::from(score) / denominator).round() as u32;
            (doc, document_score(&d, query, &tokens, score.max(1)))
        })
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (doc, score) in ranked.into_iter().take(TOP_N * 3) {
        let d = doc_at(bytes, h, doc);
        if !seen.insert(d.body.as_ptr()) {
            continue;
        }
        out.push((score, source_name(bytes, h, d.source_id).to_owned(), snippet(d.body, &tokens, SNIPPET_CHARS)));
        if out.len() >= TOP_N {
            break;
        }
    }
    Ok(out)
}

/// Сборка индекса для тестов: тот же формат, что у `scripts/build_rag_index.py`.
#[cfg(test)]
pub(crate) fn build_index(sources: &[&str], docs: &[(&str, &str, &str, &str)]) -> Vec<u8> {
    use std::collections::BTreeMap;
    let mut pool: Vec<u8> = Vec::new();
    let mut interned: HashMap<String, (u32, u32)> = HashMap::new();
    let mut intern = |s: &str| -> (u32, u32) {
        *interned.entry(s.to_owned()).or_insert_with(|| {
            let at = pool.len() as u32;
            pool.extend_from_slice(s.as_bytes());
            (at, s.len() as u32)
        })
    };
    let source_refs: Vec<_> = sources.iter().map(|s| intern(s)).collect();
    let mut inverted: BTreeMap<String, std::collections::BTreeSet<u32>> = BTreeMap::new();
    let mut doc_rows = Vec::new();
    for (index, (source, title, keywords, body)) in docs.iter().enumerate() {
        let sid = sources.iter().position(|s| s == source).expect("known source") as u32;
        doc_rows.push((sid, intern(title), intern(keywords), intern(body)));
        for token in tokenize(&format!("{title} {keywords} {body}")) {
            inverted.entry(token).or_default().insert(index as u32);
        }
    }
    let token_refs: Vec<_> = inverted.keys().map(|t| intern(t)).collect();
    let strings_off = HEADER + sources.len() * 8;
    let docs_off = strings_off + pool.len();
    let inverted_off = docs_off + docs.len() * DOC_SIZE;
    let mut out = MAGIC.to_vec();
    for value in [VERSION, sources.len() as u32, docs.len() as u32, inverted.len() as u32, strings_off as u32, docs_off as u32, inverted_off as u32] {
        out.extend(value.to_le_bytes());
    }
    for (off, len) in source_refs {
        out.extend(off.to_le_bytes());
        out.extend(len.to_le_bytes());
    }
    out.extend(&pool);
    for (sid, title, keywords, body) in doc_rows {
        for value in [sid, title.0, title.1, keywords.0, keywords.1, body.0, body.1] {
            out.extend(value.to_le_bytes());
        }
    }
    for ((_, postings), (off, len)) in inverted.iter().zip(token_refs) {
        for value in [off, len, postings.len() as u32] {
            out.extend(value.to_le_bytes());
        }
        for doc in postings {
            out.extend(doc.to_le_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rag_with(name: &str, bytes: &[u8], dir: &Path) -> Rag {
        let path = dir.join(format!("{name}.bin"));
        std::fs::write(&path, bytes).unwrap();
        Rag::open(&[RagConfig { name: name.into(), index: path, description: format!("корпус {name}") }])
    }

    fn sample() -> Vec<u8> {
        build_index(
            &["system", "logs"],
            &[
                ("system", "Путь запроса", "запрос путь шаги", "## Путь запроса\n\nШаг 1: Widget принимает запрос. Шаг 2: проверка прав."),
                ("system", "Widget overview", "обзор widget", "Widget — сервис приёма запросов на C++."),
                ("logs", "connection {} lost", "__applog", "Потеряно соединение: повтор через пять секунд."),
            ],
        )
    }

    #[test]
    fn finds_documents_and_filters_by_source() {
        let dir = tempfile::tempdir().unwrap();
        let rag = rag_with("kb", &sample(), dir.path());
        let found = rag.lookup("путь запроса", None, None).unwrap();
        assert!(found.text.contains("Путь запроса") && found.text.starts_with("[system]"), "{}", found.text);
        assert_eq!((found.results > 0, found.hit.as_slice()), (true, ["kb".to_string()].as_slice()));
        // C++ ищется как cpp.
        assert!(rag.lookup("c++", Some("kb"), Some("system")).is_ok());
        let by_source = rag.lookup("widget", Some("kb"), Some("system")).unwrap();
        assert!(by_source.text.contains("Widget") && !by_source.text.contains("[system]"));
        assert!(rag.lookup("widget", None, Some("nope")).unwrap_err().contains("неизвестный source"));
        assert!(rag.lookup("widget", Some("other"), None).unwrap_err().contains("неизвестный rag"));
        assert!(rag.lookup("  ", None, None).is_err());
        let none = rag.lookup("несуществующееслово", None, None).unwrap();
        assert_eq!((none.results, none.hit.is_empty()), (0, true));
        assert!(none.text.contains("ничего не нашлось"));
    }

    /// Карточка лога в общем поиске открывается только словом из шаблона.
    #[test]
    fn log_cards_need_a_template_word() {
        let dir = tempfile::tempdir().unwrap();
        let rag = rag_with("kb", &sample(), dir.path());
        let general = rag.lookup("соединение секунд", None, None).unwrap();
        assert_eq!(general.results, 0, "{}", general.text);
        let explicit = rag.lookup("соединение секунд", None, Some("logs")).unwrap();
        assert_eq!(explicit.results, 1);
        assert_eq!(rag.lookup("connection", None, None).unwrap().results, 1);
    }

    #[test]
    fn merges_several_indexes_and_labels_them() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("a.bin");
        let second = dir.path().join("b.bin");
        std::fs::write(&first, build_index(&["s"], &[("s", "Alpha doc", "alpha", "alpha справка")])).unwrap();
        std::fs::write(&second, build_index(&["s"], &[("s", "Beta doc", "beta", "beta справка")])).unwrap();
        let rag = Rag::open(&[
            RagConfig { name: "a".into(), index: first, description: String::new() },
            RagConfig { name: "b".into(), index: second, description: String::new() },
        ]);
        let both = rag.lookup("справка", None, None).unwrap();
        assert_eq!(both.searched, ["a", "b"]);
        assert!(both.text.contains("(a)") && both.text.contains("(b)"), "{}", both.text);
        let only = rag.lookup("справка", Some("b"), None).unwrap();
        assert!(only.text.contains("beta") && !only.text.contains("alpha") && !only.text.contains("(b)"));
        let info = rag.list();
        assert_eq!((info[0].docs, info[0].sources.clone(), info[0].error.clone()), (1, vec!["s".to_string()], None));
    }

    #[test]
    fn broken_files_are_reported_not_panicked() {
        let dir = tempfile::tempdir().unwrap();
        let good = sample();
        for (label, bytes) in [
            ("short", b"BDRAG1".to_vec()),
            ("magic", vec![0u8; 80]),
            ("cut", good[..good.len() - 7].to_vec()),
            ("offsets", {
                let mut bytes = good.clone();
                bytes[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
                bytes
            }),
        ] {
            let rag = rag_with(label, &bytes, dir.path());
            assert!(rag.list()[0].error.is_some(), "{label}");
            assert!(rag.lookup("widget", None, None).unwrap_err().contains("недоступен"), "{label}");
        }
        let missing = Rag::open(&[RagConfig { name: "x".into(), index: dir.path().join("none.bin"), description: String::new() }]);
        assert!(missing.list()[0].error.is_some());
    }

    #[test]
    fn answers_stay_short() {
        let dir = tempfile::tempdir().unwrap();
        let body = "слово ".repeat(5000);
        let docs: Vec<(&str, &str, &str, &str)> = (0..5).map(|_| ("s", "Doc", "слово", body.as_str())).collect();
        let rag = rag_with("big", &build_index(&["s"], &docs), dir.path());
        let found = rag.lookup("слово", None, None).unwrap();
        assert!(found.text.chars().count() <= RESULT_CHARS + 8);
    }

    #[test]
    fn tokenizer_keeps_digits_and_cpp() {
        assert_eq!(tokenize("C++ ID 7 x"), ["cpp", "id", "7"]);
        assert!(opens_log_template("connection {} lost", &["lost".into()]));
        assert!(!opens_log_template("connection lost", &["error".into()]));
    }

    /// Индекс, собранный `scripts/build_rag_index.py`, читается этим кодом:
    /// формат писателя и читателя не расходится.
    #[test]
    fn reads_an_index_built_by_the_script() {
        let dir = tempfile::tempdir().unwrap();
        let corpus = dir.path().join("demo.json");
        std::fs::write(
            &corpus,
            serde_json::json!({"id":"demo","cards":[
                {"title":"Widget","keywords":["виджет","widget"],"body":"Widget принимает запросы. C++ сервис."},
                {"title":"connection {} lost","keywords":"__netlog","body":"Потеряно соединение."}]})
            .to_string(),
        )
        .unwrap();
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../scripts/build_rag_index.py");
        let index = dir.path().join("demo.bin");
        let built = std::process::Command::new("python3").arg("-I").arg(&script).arg("-o").arg(&index).arg(&corpus).output();
        let Ok(built) = built else { return }; // нет python3 — проверка пропускается
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let rag = Rag::open(&[RagConfig { name: "demo".into(), index, description: String::new() }]);
        let info = &rag.list()[0];
        assert_eq!((info.docs, info.sources.clone(), info.error.clone()), (2, vec!["demo".to_string()], None));
        assert!(rag.lookup("виджет", None, None).unwrap().text.contains("Widget принимает"));
        assert_eq!(rag.lookup("c++", None, None).unwrap().results, 1);
        assert_eq!(rag.lookup("соединение", None, None).unwrap().results, 0, "карточка лога без слова шаблона");
    }
}
