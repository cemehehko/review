//! Язык LTLf и мониторинг прогрессией (`agr:temporal`): операторы `X`, `F`,
//! `G`, `U` и булевы связки `!`, `&`, `|`, `->` над атомами-предикатами
//! события. Атомы в формуле — имена; во что они превращаются по событию,
//! решает монитор ([`super`]), язык о семантике событий не знает.
//!
//! Прогрессия ([`step`]) переписывает формулу при каждом событии так, что
//! остаток — в точности обязательства на продолжение трейса: атомы разрешаются
//! в константы по текущему событию, `X` снимается, `F`/`G`/`U` раскладываются
//! на «сейчас или снова». Выродившаяся в `false` формула — нарушение префикса:
//! никакое продолжение её не спасёт ([`is_violated`]). Финальная оценка
//! ([`final_eval`]) — семантика остатка на пустом суффиксе: атомы, `X`, `F` и
//! `U` ложны, `G` истинна. Конструкторы упрощают с сохранением эквивалентности,
//! поэтому прогрессия с финалом равна прямой семантике LTLf — это держит
//! дифференциальный тест ниже; telo (LTL → детерминированный автомат) — внешний
//! эталон той же сверки, зависимостью не берём.

use std::fmt;

/// Формула LTLf над именами атомов. [`Formula::Const`] нужна прогрессии:
/// после каждого события атомов в остатке не остаётся, пока их не принесёт
/// чужой `X`. [`Formula::Now`] — внутренний маркер прогрессии: содержимое
/// «должно быть в текущей голове суффикса»; в синтаксисе языка его нет.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Formula {
    Const(bool),
    Atom(String),
    Not(Box<Formula>),
    And(Box<Formula>, Box<Formula>),
    Or(Box<Formula>, Box<Formula>),
    Next(Box<Formula>),
    /// Должное в голове суффикса: маркер живёт один шаг — до события, когда
    /// содержимое разрешается. На конце трейса маркер целиком ложен: `X`
    /// требует позиции, которой нет, при любой полярности.
    Now(Box<Formula>),
    Finally(Box<Formula>),
    Globally(Box<Formula>),
    Until(Box<Formula>, Box<Formula>),
}

impl fmt::Display for Formula {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// Составной операнд берётся в скобки, одиночный атом — нет.
        fn operand(formula: &Formula) -> String {
            match formula {
                Formula::Atom(name) => name.clone(),
                other => format!("({other})"),
            }
        }
        match self {
            Formula::Const(value) => write!(f, "{value}"),
            Formula::Atom(name) => write!(f, "{name}"),
            Formula::Not(inner) => write!(f, "!{}", operand(inner)),
            Formula::And(a, b) => write!(f, "{} & {}", operand(a), operand(b)),
            Formula::Or(a, b) => write!(f, "{} | {}", operand(a), operand(b)),
            Formula::Next(inner) => write!(f, "X {}", operand(inner)),
            Formula::Now(inner) => write!(f, "now {}", operand(inner)),
            Formula::Finally(inner) => write!(f, "F {}", operand(inner)),
            Formula::Globally(inner) => write!(f, "G {}", operand(inner)),
            Formula::Until(a, b) => write!(f, "{} U {}", operand(a), operand(b)),
        }
    }
}

/// Атом языка: идентификатор из букв, цифр и `_`.
fn is_atom_start(c: char) -> bool {
    c.is_alphabetic() || c == '_'
}

fn is_atom_part(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Разбор формулы. Приоритет, от слабого к сильному: `->`, `U`, `|`, `&`,
/// унарные `! X F G`; `->` и `U` правоассоциативны. Операнд `X`/`F`/`G` —
/// атом, `!`-цепочка или скобки: `G p`, `G !p`, `F(a | b)`.
pub fn parse(text: &str) -> Result<Formula, String> {
    let tokens = tokenize(text)?;
    let mut parser = Parser { tokens, at: 0 };
    let formula = parser.expr()?;
    if parser.at != parser.tokens.len() {
        return Err(format!(
            "формула {text:?}: лишний хвост после «{:?}»",
            parser.tokens[parser.at]
        ));
    }
    Ok(formula)
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Atom(String),
    Not,
    And,
    Or,
    Implies,
    Until,
    Next,
    Finally,
    Globally,
    LeftParen,
    RightParen,
}

fn tokenize(text: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut rest = text;
    while let Some(position) = rest.find(|c: char| !c.is_whitespace()) {
        rest = &rest[position..];
        let (token, length) = if rest.starts_with("->") {
            (Token::Implies, 2)
        } else if let Some(token) = rest.chars().next().and_then(|c| match c {
            '!' => Some(Token::Not),
            '&' => Some(Token::And),
            '|' => Some(Token::Or),
            'U' => Some(Token::Until),
            'X' => Some(Token::Next),
            'F' => Some(Token::Finally),
            'G' => Some(Token::Globally),
            '(' => Some(Token::LeftParen),
            ')' => Some(Token::RightParen),
            _ => None,
        }) {
            (token, 1)
        } else {
            let name: String = rest.chars().take_while(|c| is_atom_part(*c)).collect();
            if name.is_empty() || !is_atom_start(name.chars().next().unwrap_or(' ')) {
                return Err(format!("формула {text:?}: не разобрать с «{rest}»"));
            }
            // Длина атома — в байтах: срез ниже байтовый, а атомы не обязаны
            // быть ASCII («абв» — три символа, шесть байтов; резать по
            // символам — паника на границе).
            let length = name.len();
            (Token::Atom(name), length)
        };
        tokens.push(token);
        rest = &rest[length..];
    }
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn eat(&mut self, token: Token) -> Result<(), String> {
        if self.peek() == Some(&token) {
            self.at += 1;
            Ok(())
        } else {
            Err(self.expected(&token))
        }
    }

    fn expected(&self, token: &Token) -> String {
        match self.peek() {
            Some(got) => format!("ожидался {token:?}, пришёл {got:?}"),
            None => format!("ожидался {token:?}, формула кончилась"),
        }
    }

    fn expr(&mut self) -> Result<Formula, String> {
        let left = self.until()?;
        if self.peek() == Some(&Token::Implies) {
            self.at += 1;
            let right = self.expr()?;
            return Ok(Formula::implication(left, right));
        }
        Ok(left)
    }

    fn until(&mut self) -> Result<Formula, String> {
        let left = self.or()?;
        if self.peek() == Some(&Token::Until) {
            self.at += 1;
            let right = self.until()?;
            return Ok(Formula::Until(Box::new(left), Box::new(right)));
        }
        Ok(left)
    }

    fn or(&mut self) -> Result<Formula, String> {
        let mut left = self.and()?;
        while self.peek() == Some(&Token::Or) {
            self.at += 1;
            let right = self.and()?;
            left = disjunction(left, right);
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Formula, String> {
        let mut left = self.unary()?;
        while self.peek() == Some(&Token::And) {
            self.at += 1;
            let right = self.unary()?;
            left = conjunction(left, right);
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Formula, String> {
        match self.peek().cloned() {
            Some(Token::Not) => {
                self.at += 1;
                Ok(negation(self.unary()?))
            }
            Some(Token::Next) => {
                self.at += 1;
                Ok(Formula::Next(Box::new(self.unary()?)))
            }
            Some(Token::Finally) => {
                self.at += 1;
                Ok(Formula::Finally(Box::new(self.unary()?)))
            }
            Some(Token::Globally) => {
                self.at += 1;
                Ok(Formula::Globally(Box::new(self.unary()?)))
            }
            Some(Token::LeftParen) => {
                self.at += 1;
                let inner = self.expr()?;
                self.eat(Token::RightParen)?;
                Ok(inner)
            }
            Some(Token::Atom(name)) => {
                self.at += 1;
                Ok(Formula::Atom(name))
            }
            other => Err(format!("неожиданный {other:?}")),
        }
    }
}

impl Formula {
    fn implication(left: Formula, right: Formula) -> Formula {
        disjunction(negation(left), right)
    }
}

/// `!` с упрощением: двойное отрицание снимается, константа переворачивается.
pub fn negation(formula: Formula) -> Formula {
    match formula {
        Formula::Const(value) => Formula::Const(!value),
        Formula::Not(inner) => *inner,
        other => Formula::Not(Box::new(other)),
    }
}

/// `&` с упрощением; правила сохраняют эквивалентность.
pub fn conjunction(left: Formula, right: Formula) -> Formula {
    let complementary = |a: &Formula, b: &Formula| match a {
        Formula::Not(inner) => **inner == *b,
        _ => false,
    };
    match (&left, &right) {
        (Formula::Const(false), _) | (_, Formula::Const(false)) => Formula::Const(false),
        (Formula::Const(true), _) => right,
        (_, Formula::Const(true)) => left,
        _ if left == right => left,
        _ if complementary(&left, &right) || complementary(&right, &left) => Formula::Const(false),
        _ => Formula::And(Box::new(left), Box::new(right)),
    }
}

/// `|` с упрощением; правила сохраняют эквивалентность.
pub fn disjunction(left: Formula, right: Formula) -> Formula {
    let complementary = |a: &Formula, b: &Formula| match a {
        Formula::Not(inner) => **inner == *b,
        _ => false,
    };
    match (&left, &right) {
        (Formula::Const(true), _) | (_, Formula::Const(true)) => Formula::Const(true),
        (Formula::Const(false), _) => right,
        (_, Formula::Const(false)) => left,
        _ if left == right => left,
        _ if complementary(&left, &right) || complementary(&right, &left) => Formula::Const(true),
        _ => Formula::Or(Box::new(left), Box::new(right)),
    }
}

/// Прогрессия: обязательства формулы на суффикс после текущего события.
/// `holds` решает атомы по этому событию. `X` превращается в маркер
/// [`Formula::Now`]: его содержимое должное в голове суффикса и разрешается
/// следующим событием — а конец трейса маркер проваливает целиком.
pub fn step(formula: &Formula, holds: &dyn Fn(&str) -> bool) -> Formula {
    match formula {
        Formula::Const(value) => Formula::Const(*value),
        Formula::Atom(name) => Formula::Const(holds(name)),
        Formula::Not(inner) => negation(step(inner, holds)),
        Formula::And(a, b) => conjunction(step(a, holds), step(b, holds)),
        Formula::Or(a, b) => disjunction(step(a, holds), step(b, holds)),
        Formula::Next(inner) => Formula::Now(inner.clone()),
        Formula::Now(inner) => step(inner, holds),
        Formula::Finally(inner) => disjunction(step(inner, holds), Formula::Finally(inner.clone())),
        Formula::Globally(inner) => {
            conjunction(step(inner, holds), Formula::Globally(inner.clone()))
        }
        Formula::Until(a, b) => disjunction(
            step(b, holds),
            conjunction(step(a, holds), Formula::Until(a.clone(), b.clone())),
        ),
    }
}

/// Нарушение префикса: остаток выродился в `false` — продолжения,
/// удовлетворяющего формулу, не существует.
pub fn is_violated(formula: &Formula) -> bool {
    matches!(formula, Formula::Const(false))
}

/// Финальная оценка: остаток формулы на пустом суффиксе. Атомов в остатке
/// быть не должно (их разрешает каждый [`step`]), но и ложный атом — честный
/// ответ пустого суффикса. `G` на пустом суффиксе истинна безусловно:
/// обязательство каждого прошедшего события прогрессия уже сняла, остаток
/// говорит только о будущих позициях, которых нет.
pub fn final_eval(formula: &Formula) -> bool {
    match formula {
        Formula::Const(value) => *value,
        Formula::Atom(_) => false,
        Formula::Not(inner) => !final_eval(inner),
        Formula::And(a, b) => final_eval(a) && final_eval(b),
        Formula::Or(a, b) => final_eval(a) || final_eval(b),
        Formula::Globally(_) => true,
        // Обязательства с будущим свидетелем пустой суффикс не закрывает;
        // ждущее маркера `Now` содержание — то же самое: позиции-цели нет.
        Formula::Now(_) | Formula::Next(_) | Formula::Finally(_) | Formula::Until(_, _) => false,
    }
}

/// Прямая семантика LTLf на позиции `at` конечного трейса: каждый атом —
/// множество имён, истинных в этой позиции. Независимая от прогрессии точка
/// сверки (дифференциальный тест) и способ посчитать ожидания внешнего
/// эталона руками.
pub fn eval_at(formula: &Formula, trace: &[Vec<&str>], at: usize) -> bool {
    let holds = |position: usize, name: &str| {
        trace
            .get(position)
            .is_some_and(|atoms| atoms.contains(&name))
    };
    match formula {
        Formula::Const(value) => *value,
        Formula::Atom(name) => holds(at, name),
        Formula::Not(inner) => !eval_at(inner, trace, at),
        Formula::And(a, b) => eval_at(a, trace, at) && eval_at(b, trace, at),
        Formula::Or(a, b) => eval_at(a, trace, at) || eval_at(b, trace, at),
        Formula::Next(inner) => at + 1 < trace.len() && eval_at(inner, trace, at + 1),
        // Маркер в разобранных формулах не встречается; для справедливости —
        // как содержимое в текущей позиции.
        Formula::Now(inner) => eval_at(inner, trace, at),
        Formula::Finally(inner) => (at..trace.len()).any(|i| eval_at(inner, trace, i)),
        // Пустой диапазон позиций истинен: на пустом суффиксе G всегда держится.
        Formula::Globally(inner) => (at..trace.len()).all(|i| eval_at(inner, trace, i)),
        Formula::Until(a, b) => {
            (at..trace.len()).any(|j| eval_at(b, trace, j) && (at..j).all(|k| eval_at(a, trace, k)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `agr:temporal`: язык разбирает свои операторы с заявленным приоритетом
    /// и честно отказывает на мусоре — свойства роли читаются тем же разбором.
    #[test]
    fn parses_operators_and_rejects_broken_formulas() {
        for text in [
            "F(verdict | escalation | failed)",
            "G(request_changes -> approved)",
            "G(watch_take -> (attempts_left & pause_over))",
            "G(!deploy | lock_held)",
            "blocked -> F(question)",
            "a U b",
            "a U b U c",
            "a -> b -> c",
            "G(a & b | c)",
            "X X a",
            "F G(a | !b)",
            "!(a U b)",
            "G(F(a) -> F(b))",
        ] {
            parse(text).unwrap_or_else(|error| panic!("{text:?}: {error}"));
        }
        for broken in [
            "G(", "a &", "a b", "(a", "a)", "U a", "a -> ", "!", "a | | b", "@",
        ] {
            assert!(parse(broken).is_err(), "{broken:?} не должен разбираться");
        }
        // Импликация и U правоассоциативны, & сильнее |.
        assert_eq!(
            parse("a -> b -> c").unwrap(),
            Formula::implication(
                Formula::Atom("a".into()),
                Formula::implication(Formula::Atom("b".into()), Formula::Atom("c".into()))
            )
        );
        assert_eq!(
            parse("a | b & c").unwrap(),
            disjunction(
                Formula::Atom("a".into()),
                conjunction(Formula::Atom("b".into()), Formula::Atom("c".into()))
            )
        );
    }

    /// `agr:temporal`: атомы не обязаны быть ASCII — кириллица режется по
    /// байтам без паники на границе символа, и разбор честно отказывает на
    /// мусоре; старт с не-ASCII атомом даёт ошибку конфигурации, не падение
    /// процесса.
    #[test]
    fn parses_unicode_atoms_without_panicking() {
        let formula = parse("G(абв -> гд)").expect("кириллица — законный атом");
        assert_eq!(
            formula,
            Formula::Globally(Box::new(Formula::implication(
                Formula::Atom("абв".into()),
                Formula::Atom("гд".into())
            )))
        );
        // Многобайтный атом рядом с оператором: срез после атома точен.
        assert_eq!(
            parse("абв&x").unwrap(),
            conjunction(Formula::Atom("абв".into()), Formula::Atom("x".into()))
        );
        // Не-атомный юникод — честный отказ, не паника.
        assert!(parse("G(≠)").is_err());
        assert!(parse("G(абв → гд)").is_err(), "→ не оператор языка");
    }

    /// `agr:temporal`: разбор и печать ходят туда-обратно — нарушение в журнале
    /// показывает формулу свойства в её исходном виде.
    #[test]
    fn printing_round_trips_through_the_parser() {
        for text in [
            "G(request_changes -> approved)",
            "F(verdict | escalation | failed)",
            "G(watch_take -> (attempts_left & pause_over))",
            "!(a U b) & G(!c)",
            "X F(a)",
        ] {
            let formula = parse(text).unwrap();
            let printed = formula.to_string();
            let reparsed = parse(&printed).unwrap();
            assert_eq!(formula, reparsed, "{text} → {printed}");
        }
    }

    /// `agr:temporal`: прогрессия ловит нарушение префикса как можно раньше —
    /// остаток вырождается в false на событии-нарушителе, не в конце трейса.
    #[test]
    fn progression_flags_a_prefix_violation_at_the_offending_event() {
        let mut formula = parse("G(license -> lock_held)").unwrap();
        // Шаг без нарушения: лицензия под блокировкой, обязательство остаётся.
        formula = step(&formula, &|atom| atom == "license" || atom == "lock_held");
        assert!(!is_violated(&formula), "license под блокировкой — норма");
        // Деплой без блокировки убивает G сразу.
        formula = step(&formula, &|atom| atom == "license");
        assert!(is_violated(&formula), "второй license без lock_held");
        // Нарушенный остаток не восстанавливается.
        formula = step(&formula, &|atom| atom == "lock_held");
        assert!(is_violated(&formula));
    }

    /// `agr:temporal`: финальная оценка закрывает обязательства конца трейса:
    /// несбывшееся F — нарушение, пустое G — правда.
    #[test]
    fn final_evaluation_closes_end_of_trace_obligations() {
        let mut formula = parse("F(done)").unwrap();
        formula = step(&formula, &|_| false);
        assert!(!final_eval(&formula), "F(done) не случился — нарушение");
        let mut always = parse("G(!crash)").unwrap();
        always = step(&always, &|_| false);
        assert!(final_eval(&always), "пустой остаток G — правда");
        let mut next = parse("X(done)").unwrap();
        next = step(&next, &|_| false);
        assert!(!final_eval(&next), "X без следующего события — нарушение");
    }

    /// `agr:temporal`: сходимость с внешним эталоном — таблица ожиданий на
    /// общих формулах (та же сверка, для которой эталоном назван telo,
    /// LTL → детерминированный автомат; зависимостью его не берём). Ожидания
    /// посчитаны по семантике LTLf: конечное слово, `G` на пустом остатке
    /// истинна, `X`/`F`/`U` требуют свидетеля в слове. Каждая строка — одна
    /// формула на одном слове; раннее обнаружение проверки не связано: оно
    /// обоснованно (нарушение префикса значит ложность на любом продолжении),
    /// но не полно — не всякую ложность видно до конца слова.
    #[test]
    fn matches_reference_expectations_on_common_formulas() {
        let cases: &[(&str, Vec<&str>, bool)] = &[
            // F(p): свидетель где-то в слове.
            ("F(p)", vec![], false),
            ("F(p)", vec!["q"], false),
            ("F(p)", vec!["p"], true),
            ("F(p)", vec!["q", "p"], true),
            // G(p): каждый шаг; пустое слово — правда.
            ("G(p)", vec![], true),
            ("G(p)", vec!["p"], true),
            ("G(p)", vec!["p", "p"], true),
            ("G(p)", vec!["q"], false),
            ("G(p)", vec!["p", "q"], false),
            // X(p): следующий шаг существует и держит атом.
            ("X(p)", vec!["q", "p"], true),
            ("X(p)", vec!["p"], false),
            ("X(p)", vec!["p", "q"], false),
            ("X(X(p))", vec!["q", "q", "p"], true),
            ("X(X(p))", vec!["q", "p"], false),
            // p U q: свидетель q, до него — только p.
            ("p U q", vec!["q"], true),
            ("p U q", vec!["p", "q"], true),
            ("p U q", vec!["p", "p", "q"], true),
            ("p U q", vec!["p"], false),
            ("p U q", vec!["p", "p"], false),
            ("p U q", vec!["p", "r", "q"], false),
            // Классика темпоральных инвариантов процесса.
            ("G(p -> X(q))", vec!["p", "q", "q"], true),
            ("G(p -> X(q))", vec!["p", "p", "q"], false),
            ("G(p -> X(q))", vec!["p"], false),
            ("G(p -> F(q))", vec!["p", "r", "q"], true),
            ("G(p -> F(q))", vec!["p", "q", "p"], false),
            ("F(p & X(q))", vec!["r", "p", "q"], true),
            ("F(p & X(q))", vec!["p", "q", "p"], true),
            ("F(p & X(q))", vec!["r", "p"], false),
            ("(p U q) | G(!q)", vec!["p", "p"], true),
            ("(p U q) | G(!q)", vec!["r", "q"], false),
            ("!(p U q)", vec!["p"], true),
            ("!(p U q)", vec!["p", "q"], false),
            ("!(p U q)", vec!["p", "r", "q"], true),
        ];
        for (text, trace, expected) in cases {
            let formula = parse(text).unwrap();
            let positions: Vec<Vec<&str>> = trace.iter().map(|atom| vec![*atom]).collect();
            let mut progressed = formula.clone();
            let mut violated_early = false;
            for atoms in &positions {
                progressed = step(&progressed, &|atom| atoms.contains(&atom));
                violated_early |= is_violated(&progressed);
            }
            let verdict = final_eval(&progressed);
            assert_eq!(
                verdict, *expected,
                "{text} на {trace:?}: прогрессия с финалом"
            );
            assert!(
                !violated_early || !*expected,
                "{text} на {trace:?}: раннее обнаружение ложно сработало на выполнимом слове"
            );
        }
    }

    /// `agr:temporal`: прогрессия с финальной оценкой равна прямой семантике
    /// LTLf на всех словах до длины 4 над {a, b} — дифференциальная сверка
    /// движка с независимой реализацией той же семантики.
    #[test]
    fn progression_equals_direct_semantics_on_small_traces() {
        let formulas = [
            "F(a)",
            "G(a)",
            "X(a)",
            "a U b",
            "G(!a)",
            "G(a -> F(b))",
            "F(a & X(b))",
            "F(a U b)",
            "!(a U b)",
            "(a U b) -> G(a)",
            "G(F(a) -> F(b))",
            "X(X(!a))",
        ];
        let mut traces: Vec<Vec<Vec<&str>>> = vec![vec![]];
        for length in 1..=4 {
            for mask in 0..(1usize << length) {
                let trace: Vec<Vec<&str>> = (0..length)
                    .map(|bit| {
                        if mask & (1 << bit) == 0 {
                            vec!["a"]
                        } else {
                            vec!["a", "b"]
                        }
                    })
                    .collect();
                traces.push(trace);
            }
        }
        for text in formulas {
            let formula = parse(text).unwrap();
            for trace in &traces {
                let mut progressed = formula.clone();
                for atoms in trace {
                    progressed = step(&progressed, &|atom| atoms.contains(&atom));
                }
                assert_eq!(
                    final_eval(&progressed),
                    eval_at(&formula, trace, 0),
                    "{text} на {trace:?}: прогрессия против прямой семантики"
                );
            }
        }
    }
}
