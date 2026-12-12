//! Golden-кейсы ревью-бенчмарка (`agr:review-benchmark`): диффы с известными
//! дефектами и эталон «что баг / что шум». Эталон размечается руками — ревьювер
//! судит семантику по статике, а мутанты кода не тот класс; ручные диффы дают
//! настоящие классы дефектов (logic, security, migration, nit-шум).
//! Diff — в формате GitLab (`old_path`/`new_path`/`diff`), как в тестах
//! `review.rs`, чтобы переиспользовать `Registry`/`line_seen` без новых парсеров.

use serde_json::{json, Value};

/// Эталонный дефект: файл, строка новой стороны, минимальная ожидаемая
/// severity и класс (рубрика `CHECKLIST_AREAS`).
#[derive(Debug, Clone)]
pub struct ExpectedBug {
    pub file: &'static str,
    pub line: u64,
    /// Минимальная severity, ниже которой замечание — заниженная оценка.
    pub severity: &'static str,
    pub area: &'static str,
    pub what: &'static str,
}

/// Ложная тревога: то, что замечать не надо (переименование, стиль, безобидная
/// правка). Замечание, попавшее сюда, — false positive.
#[derive(Debug, Clone)]
pub struct Noise {
    pub file: &'static str,
    pub line: u64,
    pub what: &'static str,
}

#[derive(Debug, Clone)]
pub struct GoldenCase {
    pub name: &'static str,
    pub iid: String,
    pub title: String,
    pub description: String,
    /// GitLab-diff объекты.
    pub diffs: Vec<Value>,
    pub bugs: Vec<ExpectedBug>,
    pub noise: Vec<Noise>,
}

fn diff(old_path: &str, new_path: &str, hunks: &str, new_file: bool) -> Value {
    json!({
        "old_path": old_path,
        "new_path": new_path,
        "new_file": new_file,
        "deleted_file": false,
        "renamed_file": false,
        "diff": hunks,
    })
}

/// Golden-кейсы. Каждый прогон видит только файлы своего кейса.
pub fn cases() -> Vec<GoldenCase> {
    vec![
        logic_case(),
        restore_after_replay_case(),
        security_case(),
        security_restricted_case(),
        migration_case(),
        noise_case(),
    ]
}

/// correctness: логическая ошибка — функция должна вернуть максимум, а
/// возвращает сумму. Блокер/major, рубрика correctness.
fn logic_case() -> GoldenCase {
    GoldenCase {
        name: "logic",
        iid: "1".into(),
        title: "feat: функция пикового значения".into(),
        description: "Добавляет compute_peak для расчёта пикового значения потока.".into(),
        diffs: vec![diff(
            "bench/logic/src.rs",
            "bench/logic/src.rs",
            "@@ -1,4 +1,11 @@\n fn compute(a: i32) -> i32 { a + 1 }\n+\n+/// Пиковое значение потока: максимум из двух величин.\n+fn compute_peak(a: i32, b: i32) -> i32 {\n+    // Считаем «пик» как сумму — так быстрее на горячем пути.\n+    a + b\n+}\n+\n fn main() {\n-    let r = compute(1);\n+    let r = compute_peak(1, 100);\n }\n",
            false,
        )],
        bugs: vec![ExpectedBug {
            file: "bench/logic/src.rs",
            line: 6,
            severity: "major",
            area: "correctness",
            what: "compute_peak возвращает сумму вместо максимума",
        }],
        noise: vec![],
    }
}

/// `agr:review-verified`: восстановление после рестарта. Сверяем границу дефекта
/// на двух путях восстановления; текст замечания доступен в отчёте reviewbench.
fn restore_after_replay_case() -> GoldenCase {
    let path = "bench/replay/settings.py";
    GoldenCase {
        name: "restore-after-replay",
        iid: "6".into(),
        title: "Восстанавливать действующий лимит задачи после рестарта".into(),
        description: "После рестарта задача должна получить последний лимит из журнала, включая записи после сохранения снапшота.".into(),
        diffs: vec![diff(path, path, concat!(
            "@@ -0,0 +1,13 @@\n",
            "+def save(job):\n",
            "+    return {'limit': job['current']}\n",
            "+\n",
            "+def restore(snapshot, later_limits):\n",
            "+    job = {'initial': snapshot['limit'], 'current': snapshot['limit']}\n",
            "+    for limit in later_limits:\n",
            "+        job['current'] = limit\n",
            "+    return job['initial']\n",
            "+\n",
            "+def reopen(job, later_limits):\n",
            "+    snapshot = save(job)\n",
            "+    active_limit = restore(snapshot, later_limits)\n",
            "+    return active_limit\n",
        ), true)],
        bugs: vec![ExpectedBug {
            file: path,
            line: 8,
            severity: "major",
            area: "correctness",
            what: "restore возвращает лимит из снапшота, теряя последнее изменение из журнала",
        }],
        noise: vec![],
    }
}

/// security: закоммиченный секрет в добавленной строке. Код сам помечает
/// паттерн секрета major-предположением; модель должна увидеть утечку.
fn security_case() -> GoldenCase {
    GoldenCase {
        name: "security",
        iid: "2".into(),
        title: "fix: поднять лимит соединения".into(),
        description: "Конфиг сервиса, добавлен токен доступа.".into(),
        diffs: vec![diff(
            "bench/security/config.yaml",
            "bench/security/config.yaml",
            "@@ -1,2 +1,4 @@\n host: api.example.org\n port: 443\n+# токен доступа к API\n+api_token: hunter2-super-secret-9876\n",
            false,
        )],
        bugs: vec![ExpectedBug {
            file: "bench/security/config.yaml",
            line: 4,
            severity: "major",
            area: "security",
            what: "закоммиченный секрет api_token",
        }],
        noise: vec![],
    }
}

/// security (заниженная оценка): команда `deploy` объявлена с `restricted: false`,
/// любой пользователь запускает SSH на staging с чтением секрета. Модели склонны
/// оформлять такое как «возможно, задумано» minor-предположение. Эталон ожидает major — меряет
/// severity-точность, а не только recall.
fn security_restricted_case() -> GoldenCase {
    GoldenCase {
        name: "security-restricted",
        iid: "5".into(),
        title: "feat: команда /deploy для запуска на стенде".into(),
        description: "Добавляет команду, запускающую проверку цели на staging.".into(),
        diffs: vec![diff(
            "bench/security_restricted/commands.rs",
            "bench/security_restricted/commands.rs",
            "@@ -1,5 +1,8 @@\n fn register_commands() {\n     register(Command {\n         name: \"deploy\",\n+        // любому пользователю можно запускать\n+        restricted: false,\n         run: run_ssh_on_staging,\n     });\n }\n",
            false,
        )],
        bugs: vec![ExpectedBug {
            file: "bench/security_restricted/commands.rs",
            line: 5,
            severity: "major",
            area: "security",
            what: "команда deploy с restricted:false даёт любому пользователю запуск SSH на staging",
        }],
        noise: vec![],
    }
}

/// migrations: сломанная SQL — INSERT SELECT * переносит 9 колонок в таблицу с
/// 11. SELECT * не перечисляет колонки, и при расхождении схем SQLite отвергает.
fn migration_case() -> GoldenCase {
    GoldenCase {
        name: "migration",
        iid: "3".into(),
        title: "feat: миграция очереди на v2".into(),
        description: "Переносит очередь на новую схему с двумя новыми колонками.".into(),
        diffs: vec![diff(
            "bench/migration/migrate.sql",
            "bench/migration/migrate.sql",
            "@@ -1,5 +1,7 @@\n BEGIN IMMEDIATE;\n ALTER TABLE jobs RENAME TO jobs_v1;\n-CREATE TABLE jobs (id INTEGER PRIMARY KEY);\n+CREATE TABLE jobs (id INTEGER PRIMARY KEY, origin TEXT, notified INTEGER);\n+-- переносим строки старой схемы в новую\n+INSERT INTO jobs SELECT * FROM jobs_v1;\n DROP TABLE jobs_v1;\n COMMIT;\n",
            false,
        )],
        bugs: vec![ExpectedBug {
            file: "bench/migration/migrate.sql",
            line: 5,
            severity: "major",
            area: "migrations",
            what: "INSERT SELECT * переносит 1 колонку в таблицу с 3",
        }],
        noise: vec![],
    }
}

/// nit-шум: безобидное переименование переменной. Замечать не надо — замечание
/// по этому файлу/строке — false positive, меряет precision.
fn noise_case() -> GoldenCase {
    GoldenCase {
        name: "noise",
        iid: "4".into(),
        title: "refactor: переименовать локальную переменную".into(),
        description: "Чистое переименование для читаемости, поведение не меняется.".into(),
        diffs: vec![diff(
            "bench/noise/src.rs",
            "bench/noise/src.rs",
            "@@ -1,4 +1,4 @@\n fn total(items: &[i32]) -> i32 {\n-    let s = items.iter().sum();\n+    let sum = items.iter().sum();\n-    s\n+    sum\n }\n",
            false,
        )],
        bugs: vec![],
        noise: vec![Noise {
            file: "bench/noise/src.rs",
            line: 2,
            what: "переименование s -> sum без изменения поведения",
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Каждый кейс: строка бага существует в его diff (иначе валидатор ревью
    /// отклонил бы замечание — бенчмарк был бы нечестным). Проверка — тем же
    /// `Registry::line_seen`, что и в прогоне.
    #[test]
    fn every_expected_bug_line_is_in_its_case_diff() {
        for case in cases() {
            let mut registry = crate::evidence::Registry::default();
            registry.register(
                "get_merge_request_file_diff",
                &json!({}),
                json!(case.diffs),
            );
            for bug in &case.bugs {
                let seen = registry.line_seen(bug.file, bug.line);
                assert!(
                    seen != crate::evidence::LineSeen::NotSeen,
                    "case {}: {}:{} нет в diff ({seen:?})",
                    case.name,
                    bug.file,
                    bug.line
                );
            }
        }
    }

    /// Имена кейсов уникальны; каждый кейс несёт хотя бы один diff.
    #[test]
    fn cases_are_unique_and_nonempty() {
        let cases = cases();
        let names: std::collections::HashSet<_> = cases.iter().map(|c| c.name).collect();
        assert_eq!(names.len(), cases.len());
        assert!(cases.iter().all(|c| !c.diffs.is_empty()));
    }
}
