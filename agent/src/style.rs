//! Оформление заметок и сводок (`req:chat-style`): кирпичики Markdown и
//! встроенного HTML и экранирование чужого текста. Разметку строит код, а не
//! модель: данные из GitLab (названия MR, цитаты) идут через [`escape`] и не
//! открывают чужую вёрстку.

/// Спецсимволы Markdown и HTML, которые в динамическом тексте нужно погасить.
const SPECIAL: &[char] = &['\\', '`', '*', '_', '[', ']', '<', '>', '|', '~', '&'];

/// Динамический текст — как есть, без разметки: перевод строки и табуляция
/// становятся пробелом, спецсимволы экранируются обратной косой чертой.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    // `#`, `-`, `+` в начале строки — заголовок или список; в середине безвредны.
    if text.trim_start().starts_with(['#', '-', '+']) {
        out.push('\\');
    }
    let chars: Vec<char> = text.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        match c {
            '\n' | '\r' | '\t' => out.push(' '),
            // `snake_case` внутри слова курсив не открывает: оставляем читаемым.
            '_' if i > 0
                && chars.get(i + 1).is_some_and(|n| n.is_alphanumeric())
                && chars[i - 1].is_alphanumeric() => out.push('_'),
            c if SPECIAL.contains(&c) => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

/// Обрезка до `max` знаков с «…» — по границам символов.
pub fn clip(text: &str, max: usize) -> String {
    let flat: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max {
        flat
    } else {
        format!("{}…", flat.chars().take(max).collect::<String>().trim_end())
    }
}

pub fn bold(text: &str) -> String {
    format!("**{text}**")
}

/// Код в строке: ограда длиннее любой серии обратных кавычек внутри.
pub fn code(text: &str) -> String {
    let flat = text.replace('\n', " ");
    let longest = flat.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest + 1);
    let pad = if flat.starts_with('`') || flat.ends_with('`') { " " } else { "" };
    format!("{fence}{pad}{flat}{pad}{fence}")
}

pub fn strike(text: &str) -> String {
    format!("~~{text}~~")
}

pub fn underline(text: &str) -> String {
    format!("<u>{text}</u>")
}

/// Спойлер: текст скрыт, пока человек не нажмёт (причина — подсказка над ним).
pub fn spoiler(text: &str, reason: &str) -> String {
    let reason = reason.replace('"', "'").replace(['<', '>', '&'], "");
    format!("<span data-mx-spoiler=\"{reason}\">{text}</span>")
}

/// Цвет текста (`#rrggbb`) — только для вердикта и severity, смысл от цвета не зависит.
pub fn color(text: &str, hex: &str) -> String {
    format!("<font data-mx-color=\"{hex}\">{text}</font>")
}

/// Мелкий приглушённый текст (модель, служебные сведения).
pub fn small(text: &str) -> String {
    format!("<sub>{text}</sub>")
}

/// Цитата: каждая строка с `> `.
pub fn quote(text: &str) -> String {
    text.lines().map(|line| format!("> {line}")).collect::<Vec<_>>().join("\n")
}

/// Сворачиваемый блок; Markdown внутри отделён пустыми строками, иначе клиент чата
/// выведет его буквально.
pub fn details(summary: &str, body: &str) -> String {
    format!("<details><summary>{summary}</summary>\n\n{body}\n\n</details>")
}

/// Ссылка с коротким текстом; адрес — только http(s) без пробелов и скобок.
pub fn link(text: &str, url: &str) -> String {
    let safe = (url.starts_with("http://") || url.starts_with("https://"))
        && !url.contains(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '<' | '>'));
    if safe {
        format!("[{text}]({url})")
    } else {
        text.to_string()
    }
}

/// Таблица GFM; ячейки — уже оформленный Markdown (динамическое — через `escape`);
/// вертикальная черта и перевод строки внутри ячейки гасятся.
pub fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let cell = |text: &str| text.replace('|', "\\|").replace(['\n', '\r'], " ");
    let mut lines = vec![
        format!("| {} |", headers.iter().map(|h| cell(h)).collect::<Vec<_>>().join(" | ")),
        format!("|{}|", headers.iter().map(|_| "---").collect::<Vec<_>>().join("|")),
    ];
    for row in rows {
        lines.push(format!("| {} |", row.iter().map(|c| cell(c)).collect::<Vec<_>>().join(" | ")));
    }
    lines.join("\n")
}

/// Таблица без столбцов-«одинаковок»: если во всех строках (их две и больше) значение столбца
/// одно, столбец не нужен. Первые `keep` столбцов не убираются; остаются минимум два. Столбец,
/// условие которого задано запросом (`requested`), убирается молча — оно названо в заголовке;
/// остальные одинаковые значения возвращаются сноской «(столбец, значение)». Столбцы из
/// `always` обязательны и остаются при любых значениях.
pub fn table_compact(
    headers: &[&str],
    rows: &[Vec<String>],
    keep: usize,
    requested: &[&str],
    always: &[&str],
) -> (String, Vec<(String, String)>) {
    let mut kept: Vec<usize> = (0..headers.len()).collect();
    let mut notes: Vec<(String, String)> = Vec::new();
    // Строки-разделители (заполнена только первая ячейка, например название группы) в сравнении не участвуют.
    let data: Vec<&Vec<String>> = rows.iter().filter(|r| r.iter().skip(1).any(|c| !c.is_empty())).collect();
    if data.len() >= 2 {
        for col in (keep..headers.len()).rev() {
            if kept.len() <= 2 {
                break;
            }
            let first = &data[0][col];
            if !always.contains(&headers[col]) && data.iter().all(|r| &r[col] == first) {
                kept.retain(|&c| c != col);
                if !requested.contains(&headers[col]) {
                    notes.push((headers[col].to_string(), first.clone()));
                }
            }
        }
    }
    notes.reverse();
    let heads: Vec<&str> = kept.iter().map(|&c| headers[c]).collect();
    let body: Vec<Vec<String>> = rows.iter().map(|r| kept.iter().map(|&c| r[c].clone()).collect()).collect();
    (table(&heads, &body), notes)
}

/// Сноска про одинаковые значения: «Во всех строках одинаково: Автор — sigismund · …».
pub fn constants_note(notes: &[(String, String)]) -> Option<String> {
    (!notes.is_empty()).then(|| {
        small(&format!(
            "Во всех строках одинаково: {}.",
            notes.iter().map(|(h, v)| format!("{h} — {v}")).collect::<Vec<_>>().join(" · ")
        ))
    })
}

/// Значок вердикта ревью.
pub fn verdict_badge(verdict: &str) -> &'static str {
    match verdict {
        "approve_recommended" => "✅",
        "changes_requested" => "⛔",
        "needs_human" => "❓",
        "inconclusive" => "⚠️",
        _ => "▫️",
    }
}

/// Цвет вердикта для заголовка сводки.
pub fn verdict_color(verdict: &str) -> &'static str {
    match verdict {
        "approve_recommended" => "#2e7d32",
        "changes_requested" => "#c62828",
        "needs_human" => "#ef6c00",
        _ => "#757575",
    }
}

pub fn severity_badge(severity: &str) -> &'static str {
    match severity {
        "blocker" => "🟥",
        "major" => "🟧",
        "minor" => "🟨",
        _ => "⬜",
    }
}

/// Строка счётчиков severity: `🟥 blocker 1 · 🟧 major 0 · …`.
pub fn severity_line(blocker: u32, major: u32, minor: u32, nit: u32) -> String {
    [("blocker", blocker), ("major", major), ("minor", minor), ("nit", nit)]
        .iter()
        .map(|(name, n)| format!("{} {name} {n}", severity_badge(name)))
        .collect::<Vec<_>>()
        .join(" · ")
}

pub fn pipeline_badge(status: &str) -> &'static str {
    match status {
        "success" | "passed" => "✅",
        "failed" => "❌",
        "running" | "pending" | "created" | "waiting_for_resource" | "preparing" => "⏳",
        "manual" | "scheduled" => "⏸",
        "canceled" | "skipped" => "⚪",
        _ => "▫️",
    }
}

/// «5 мин назад», «3 ч назад», «2 дн назад».
pub fn ago(now: i64, ts: i64) -> String {
    let minutes = (now - ts).max(0) / 60;
    match minutes {
        0..=1 => "только что".into(),
        2..=59 => format!("{minutes} мин назад"),
        60..=1439 => format!("{} ч назад", minutes / 60),
        _ => format!("{} дн назад", minutes / 1440),
    }
}

/// Заголовок `#`… в тексте модели — жирным: заголовки клиент чата рисует слишком крупно.
pub fn flatten_headings(text: &str) -> String {
    // `split('\n')`, а не `lines()`: перевод строки перед блоком кода должен сохраниться, иначе
    // ```` ```math ```` оказывается в конце строки с текстом и блоком не считается.
    text.split('\n')
        .map(|line| {
            let trimmed = line.trim_start();
            let hashes = trimmed.chars().take_while(|c| *c == '#').count();
            if (1..=6).contains(&hashes) && trimmed[hashes..].starts_with(' ') {
                format!("**{}**", trimmed[hashes..].trim())
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Подчистка текста модели перед отправкой (`req:chat-style`, `req:chat-formulas`): вне кода
/// заголовки — жирным, а `<…>`, которое не является разрешённым тегом клиента чата (наши `span`/`font`
/// с одним атрибутом, простые теги без атрибутов), теряет открывающую скобку (`\<`) и остаётся
/// текстом. Код в обратных кавычках и блоки кода, а также формулы вроде `a<b and c>d` не
/// меняются: `<b and c>` — не тег `b`.
pub fn sanitize_model_text(text: &str) -> String {
    use std::sync::OnceLock;
    static HIDDEN: OnceLock<regex::Regex> = OnceLock::new();
    let hidden = HIDDEN.get_or_init(|| regex::Regex::new(r"(?s)```.*?```|`[^`\n]*`").expect("regex"));
    let mut out = String::with_capacity(text.len() + 16);
    let mut last = 0;
    for found in hidden.find_iter(text) {
        out.push_str(&sanitize_prose(&text[last..found.start()]));
        out.push_str(found.as_str());
        last = found.end();
    }
    out.push_str(&sanitize_prose(&text[last..]));
    out
}

fn sanitize_prose(text: &str) -> String {
    use std::sync::OnceLock;
    static TAG: OnceLock<regex::Regex> = OnceLock::new();
    static SPOILER: OnceLock<regex::Regex> = OnceLock::new();
    static COLOR: OnceLock<regex::Regex> = OnceLock::new();
    let tag = TAG.get_or_init(|| regex::Regex::new(r"<(/?)([A-Za-z][A-Za-z0-9]*)([^<>]*)>").expect("regex"));
    let spoiler = SPOILER
        .get_or_init(|| regex::Regex::new(r#"^\s*data-mx-spoiler(?:="[^"<>&]*")?\s*$"#).expect("regex"));
    let color = COLOR.get_or_init(|| regex::Regex::new(r##"^\s*data-mx-color="#[0-9A-Fa-f]{3,8}"\s*$"##).expect("regex"));
    const PLAIN: &[&str] = &[
        "u", "sub", "sup", "del", "s", "b", "i", "strong", "em", "code", "pre", "br", "blockquote",
        "ul", "ol", "li", "details", "summary", "table", "thead", "tbody", "tr", "th", "td", "p",
    ];
    let flat = flatten_headings(text);
    tag.replace_all(&flat, |caps: &regex::Captures<'_>| {
        let (slash, name, attrs) = (&caps[1], caps[2].to_lowercase(), &caps[3]);
        if PLAIN.contains(&name.as_str()) && attrs.trim().is_empty() {
            return format!("<{slash}{name}>");
        }
        if name == "span" && slash.is_empty() && spoiler.is_match(attrs) {
            return caps[0].to_string();
        }
        if name == "font" && slash.is_empty() && color.is_match(attrs) {
            return caps[0].to_string();
        }
        if (name == "span" || name == "font") && !slash.is_empty() && attrs.trim().is_empty() {
            return format!("</{name}>");
        }
        // Не наш тег (или формула с `<`): буквальный текст.
        format!("\\{}", &caps[0])
    })
    .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;




    /// `req:chat-style`: чужой текст не открывает разметку и ссылки.
    #[test]
    fn escapes_foreign_text_so_it_cannot_open_markup() {
        let evil = "# заголовок *жирный* <script>alert(1)</script> [x](javascript:alert(1)) | ячейка\nвторая строка";
        let escaped = escape(evil);
        assert!(!escaped.contains("[x](") && !escaped.contains(" <script>"), "{escaped}");
        let row = table(&["Название"], &[vec![escape("а | б")]]);
        assert_eq!(row.lines().count(), 3, "черта в ячейке не рвёт строку таблицы: {row}");
        assert_eq!(link("x", "javascript:alert(1)"), "x");
        assert_eq!(link("x", "http://a b"), "x");
    }

    /// `req:chat-style`: из текста модели пропускается только набор тегов клиента чата, прочее — экранируется.
    #[test]
    fn model_text_keeps_allowed_markup_and_drops_the_rest() {
        let cleaned = sanitize_model_text(
            "# Итог\nэто <u>важно</u>, <span data-mx-spoiler=\"x\">тайна</span> и <script>alert(1)</script> <a href=\"http://x\">у</a> <b onclick=\"x\">b</b>",
        );
        assert!(cleaned.starts_with("**Итог**"), "{cleaned}");
        assert!(cleaned.contains("<u>важно</u>") && cleaned.contains("data-mx-spoiler") && cleaned.contains("\\<b onclick"), "{cleaned}");
        assert!(cleaned.contains("\\<script>") && cleaned.contains("\\<a href"), "{cleaned}");
    }

    /// `req:chat-style`: одинаковые столбцы убираются, заданные запросом — молча, прочие — сноской.
    #[test]
    fn drops_constant_columns_with_a_note_unless_the_query_named_them() {
        let rows = vec![
            vec!["!1".to_string(), "sigismund".into(), "0".into(), "2".into()],
            vec!["!2".to_string(), "sigismund".into(), "0".into(), "5".into()],
        ];
        let (table, notes) = table_compact(&["MR", "Автор", "🟥", "🟧"], &rows, 1, &["Автор"], &[]);
        assert!(!table.contains("Автор") && table.contains("| MR | 🟧 |"), "{table}");
        assert_eq!(notes, vec![("🟥".to_string(), "0".to_string())], "автор назван запросом: без сноски");
        assert_eq!(constants_note(&notes).unwrap(), "<sub>Во всех строках одинаково: 🟥 — 0.</sub>");
        // Одна строка — ничего не убираем; пустая сноска — None.
        let (single, none) = table_compact(&["MR", "Автор"], &rows[..1], 1, &[], &[]);
        assert!(single.contains("Автор") && none.is_empty() && constants_note(&none).is_none());
        // Обязательный столбец остаётся, даже если везде одинаков.
        let (kept_always, _) = table_compact(&["MR", "Pipeline", "🟧"], &[vec!["!1".into(), "✅".into(), "1".into()], vec!["!2".into(), "✅".into(), "2".into()]], 1, &[], &["Pipeline"]);
        assert!(kept_always.contains("Pipeline"), "{kept_always}");
        // Больше двух столбцов не схлопываем до одного.
        let same = vec![vec!["a".to_string(), "x".into()], vec!["a".to_string(), "x".into()]];
        assert_eq!(table_compact(&["К", "В"], &same, 0, &[], &[]).0.lines().next().unwrap(), "| К | В |");
    }


    #[test]
    fn badges_clip_and_headings_are_predictable() {
        assert_eq!(verdict_badge("changes_requested"), "⛔");
        assert_eq!(severity_line(1, 2, 0, 3), "🟥 blocker 1 · 🟧 major 2 · 🟨 minor 0 · ⬜ nit 3");
        assert_eq!(pipeline_badge("failed"), "❌");
        assert_eq!(clip("очень   длинное\nназвание", 8), "очень дл…");
        assert_eq!(ago(10_000, 10_000 - 7_200), "2 ч назад");
        assert_eq!(flatten_headings("# Итог\nтекст\n### Детали"), "**Итог**\nтекст\n**Детали**");
        assert_eq!(code("a`b"), "``a`b``");
    }
}
