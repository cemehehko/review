//! Хранилище состояния (`store/` в карте): журнал решений, курсоры событий,
//! память ревью, подтверждения, стоимость (`agr:decision-log`,
//! `agr:event-idempotent`, `agr:review-memory`, `agr:usefulness-metrics`).
//!
//! Первый запуск — SQLite рядом с агентом; Postgres остаётся целью, все обращения
//! идут через этот модуль. Курсор и обработанные
//! события пишутся в одной транзакции с созданной работой: повторная доставка
//! второй реакции не вызывает (`agr:event-idempotent`).

use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection,OptionalExtension};
use serde_json::Value;

/// Завершённый прогон для страницы истории.
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct FinishedRun {
    pub id: i64,
    pub project: String,
    pub iid: String,
    pub reply: bool,
    pub state: String,
    pub started: i64,
    pub finished: i64,
    pub verdict: Option<String>,
    pub reason: Option<String>,
    pub input: i64,
    pub output: i64,
    pub cache_read: i64,
    pub cost: f64,
    pub unpriced: i64,
    /// Заметка MR, на которую отвечал прогон; у ревью пусто.
    pub note: Option<String>,
    /// Обращения прогона к индексам знаний (`lookup`).
    pub rag_calls: i64,
}

/// Расход идущей задачи.
#[derive(Debug, Default, serde::Serialize)]
pub(crate) struct Spent {
    pub calls: i64,
    pub input: i64,
    pub output: i64,
    pub cache_read: i64,
    pub cache_write: i64,
    pub cost: f64,
    /// Вызовы без известной цены: `cost` их не включает.
    pub unpriced: i64,
    pub model: Option<String>,
    pub tool: Option<String>,
}

/// Строка расхода по модели за окно.
pub(crate) struct ModelUsage {
    pub identity: Option<String>,
    pub backend: String,
    pub model: String,
    pub calls: i64,
    pub input: i64,
    pub output: i64,
    pub cache_read: i64,
    pub cache_write: i64,
    pub cost: f64,
    pub unpriced: i64,
}

pub struct Store {
    pub(crate) connection: Mutex<Connection>,
    path: std::path::PathBuf,
}

impl Store {
    pub fn approval_add(&self, reviewed: &crate::approval::Reviewed<'_>, expires: i64) -> Result<i64, String> {
        let conn = self.connection.lock().expect("store mutex");
        conn.execute(
            "INSERT INTO review_approvals(project,iid,path,head_sha,note,expires) VALUES (?1,?2,?3,?4,?5,?6)",
            rusqlite::params![reviewed.project, reviewed.iid, reviewed.path, reviewed.head_sha, reviewed.note, expires],
        )
        .map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    /// Вопросы, на которые ещё можно ответить.
    pub fn approvals_pending(&self) -> Result<Vec<crate::approval::Approval>, String> {
        let conn = self.connection.lock().expect("store mutex");
        let mut query = conn
            .prepare(
                "SELECT id,project,iid,path,head_sha,note,expires FROM review_approvals
                    WHERE state='pending' AND expires>=?1 ORDER BY id",
            )
            .map_err(|e| e.to_string())?;
        let rows = query
            .query_map([now()], |r| {
                Ok(crate::approval::Approval {
                    id: r.get(0)?,
                    project: r.get(1)?,
                    iid: r.get(2)?,
                    path: r.get(3)?,
                    head_sha: r.get(4)?,
                    note: r.get(5)?,
                    expires: r.get(6)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Забрать вопрос на исполнение: `None`, если отвечать уже не на что.
    pub fn approval_take(&self, id: i64) -> Result<Option<crate::approval::Approval>, String> {
        let found = self.approvals_pending()?.into_iter().find(|a| a.id == id);
        let conn = self.connection.lock().expect("store mutex");
        let taken = conn
            .execute("UPDATE review_approvals SET state='taken' WHERE id=?1 AND state='pending'", [id])
            .map_err(|e| e.to_string())?;
        Ok(found.filter(|_| taken == 1))
    }

    pub fn approval_set_state(&self, id: i64, state: &str) -> Result<(), String> {
        let conn = self.connection.lock().expect("store mutex");
        conn.execute("UPDATE review_approvals SET state=?2 WHERE id=?1", rusqlite::params![id, state])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Снять прежние вопросы по MR: их заменяет новый итог ревью.
    pub fn approvals_expire(&self, project: &str, iid: &str) -> Result<(), String> {
        let conn = self.connection.lock().expect("store mutex");
        conn.execute(
            "UPDATE review_approvals SET state='expired' WHERE project=?1 AND iid=?2 AND state='pending'",
            [project, iid],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn sqlite_path(&self) -> Option<&Path> {
        Some(&self.path)
    }
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Одна строка журнала: решение, действие, вердикт, эскалация. Секреты сюда не
/// пишутся — до записи тексты проходит [`crate::redact`].
#[derive(Debug, Clone)]
pub struct LogEntry<'a> {
    pub kind: &'a str,
    pub role: &'a str,
    pub run: Option<i64>,
    pub data: Value,
}


/// Память ревью (`agr:review-memory`): ключ — MR + head SHA + target SHA + SHA
/// соглашений + версия роли. Target SHA хранится и полем: наблюдение сверяет
/// его при отборе — ушедшая целевая ветка меняет ключ ревью и требует нового
/// прогона (`req:review-attention`); пустая строка — записи до поля, её
/// решает только head.
#[derive(Debug, Clone)]
pub struct ReviewMemory {
    pub key: String,
    pub project: String,
    pub mr_iid: String,
    pub head_sha: String,
    pub base_sha: String,
    pub target_sha: String,
    pub verdict: String,
    pub review_id: String,
    pub report: Value,
    /// Опубликованные заметки: file, line, body-хеш, id обсуждения.
    pub published: Value,
    pub created_ts: i64,
}

/// Запись об обращении к индексу знаний.
pub(crate) struct RagCall<'a> {
    pub rag: &'a str,
    pub source: &'a str,
    pub run: Option<i64>,
    pub query: &'a str,
    pub results: i64,
    pub chars: i64,
    pub ms: i64,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub(crate) struct RagUsage {
    pub rag: String,
    pub calls: i64,
    pub empty: i64,
    pub results: i64,
    pub chars: i64,
    pub ms: i64,
    pub last: i64,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub(crate) struct RagRecent {
    pub ts: i64,
    pub rag: String,
    pub source: String,
    pub run: Option<i64>,
    pub query: String,
    pub results: i64,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("store: {}: {e}", path.display()))?;
        }
        let mut connection =
            Connection::open(path).map_err(|e| format!("store: {}: {e}", path.display()))?;
        // Клиент CLI и сервис могут одновременно открывать журнал и выполнять миграции.
        connection.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| format!("store: busy_timeout: {e}"))?;
        connection
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 CREATE TABLE IF NOT EXISTS review_queue (
                     project TEXT NOT NULL, iid TEXT NOT NULL, generation INTEGER NOT NULL,
                     active INTEGER NOT NULL DEFAULT 0, ready INTEGER NOT NULL DEFAULT 0,
                     PRIMARY KEY(project, iid));
                 CREATE TABLE IF NOT EXISTS review_skip (
                     project TEXT NOT NULL, iid TEXT NOT NULL, head_sha TEXT NOT NULL,
                     ts INTEGER NOT NULL, PRIMARY KEY(project, iid));
                 CREATE TABLE IF NOT EXISTS repository_requests (id TEXT PRIMARY KEY, ts INTEGER NOT NULL,
                     state TEXT NOT NULL, payload TEXT NOT NULL);
                 CREATE TABLE IF NOT EXISTS mr_comment_inbox (
                     note_id INTEGER PRIMARY KEY, project TEXT NOT NULL, iid TEXT NOT NULL);
                 CREATE TABLE IF NOT EXISTS webhook_events (id TEXT PRIMARY KEY, ts INTEGER NOT NULL);
                 CREATE TABLE IF NOT EXISTS review_approvals (
                     id INTEGER PRIMARY KEY, project TEXT NOT NULL, iid TEXT NOT NULL,
                     path TEXT NOT NULL, head_sha TEXT NOT NULL, note TEXT NOT NULL,
                     expires INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'pending');
                 CREATE INDEX IF NOT EXISTS webhook_events_ts ON webhook_events(ts);
                 CREATE TABLE IF NOT EXISTS review_feedback (
                     project TEXT NOT NULL, mr_iid TEXT NOT NULL, discussion_id TEXT NOT NULL,
                     run INTEGER, review_id TEXT NOT NULL DEFAULT '',
                     severity TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '',
                     file TEXT NOT NULL DEFAULT '', line INTEGER NOT NULL DEFAULT 0,
                     models TEXT NOT NULL DEFAULT '', mr_author TEXT NOT NULL DEFAULT '',
                     note_ts INTEGER NOT NULL, text TEXT NOT NULL DEFAULT '',
                     resolved INTEGER NOT NULL, resolved_by TEXT NOT NULL DEFAULT '',
                     resolved_by_bot INTEGER NOT NULL DEFAULT 0,
                     suggestion_applied INTEGER NOT NULL DEFAULT 0, line_touched INTEGER,
                     human_replies INTEGER NOT NULL DEFAULT 0,
                     replies_text TEXT NOT NULL DEFAULT '', outcome TEXT NOT NULL,
                     collected_ts INTEGER NOT NULL, note_id INTEGER,
                     PRIMARY KEY (project, mr_iid, discussion_id));
                 CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 CREATE TABLE IF NOT EXISTS processed_events (
                     event_id TEXT PRIMARY KEY, ts INTEGER NOT NULL);
                 CREATE TABLE IF NOT EXISTS decision_log (
                     id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL,
                     role TEXT NOT NULL, run INTEGER, data TEXT NOT NULL);
                 CREATE TABLE IF NOT EXISTS runs (
                     id INTEGER PRIMARY KEY, role TEXT NOT NULL, project TEXT NOT NULL,
                     mr_iid TEXT NOT NULL, head_sha TEXT NOT NULL, state TEXT NOT NULL,
                     created_ts INTEGER NOT NULL, updated_ts INTEGER NOT NULL,
                     report TEXT);
                 CREATE INDEX IF NOT EXISTS review_runs_by_revision ON runs(project,mr_iid,head_sha)
                     WHERE role='reviewer' AND state='done' AND report IS NOT NULL;
                 CREATE TABLE IF NOT EXISTS review_memory (
                     key TEXT PRIMARY KEY, project TEXT NOT NULL, mr_iid TEXT NOT NULL,
                     head_sha TEXT NOT NULL, base_sha TEXT NOT NULL DEFAULT '', target_sha TEXT NOT NULL DEFAULT '',
                     verdict TEXT NOT NULL, review_id TEXT NOT NULL,
                     report TEXT NOT NULL, published TEXT NOT NULL, created_ts INTEGER NOT NULL);
                 CREATE TABLE IF NOT EXISTS review_file_reads (
                     project TEXT NOT NULL, iid TEXT NOT NULL, base TEXT NOT NULL,
                     rules TEXT NOT NULL, version INTEGER NOT NULL, run INTEGER NOT NULL,
                     phase TEXT NOT NULL, head TEXT NOT NULL, reads TEXT NOT NULL,
                     PRIMARY KEY (project, iid, base, rules, version, run, phase));
                 CREATE TABLE IF NOT EXISTS cost_log (
                     id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, backend TEXT NOT NULL,
                     model TEXT NOT NULL, route TEXT NOT NULL, run INTEGER,
                     input INTEGER NOT NULL, output INTEGER NOT NULL,
                     cache_read INTEGER NOT NULL, cache_write INTEGER NOT NULL,
                     cost REAL);
                 CREATE TABLE IF NOT EXISTS rag_usage (
                     id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, rag TEXT NOT NULL,
                     source TEXT NOT NULL DEFAULT '', run INTEGER, query TEXT NOT NULL DEFAULT '',
                     results INTEGER NOT NULL, chars INTEGER NOT NULL, ms INTEGER NOT NULL);
                 CREATE INDEX IF NOT EXISTS rag_usage_ts ON rag_usage (ts);
                 CREATE INDEX IF NOT EXISTS review_memory_mr ON review_memory (project, mr_iid, created_ts);
                 CREATE INDEX IF NOT EXISTS cost_route_ts ON cost_log (route, ts);",
            )
            .map_err(|e| format!("store: миграции: {e}"))?;
        let migration = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let deferred_column: bool = migration.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('mr_comment_inbox') WHERE name='deferred_review')",
            [], |r|r.get(0)).map_err(|e|e.to_string())?;
        if !deferred_column {
            migration
                .execute(
                    "ALTER TABLE mr_comment_inbox ADD COLUMN deferred_review TEXT",
                    [],
                )
                .map_err(|e| format!("store: миграция отложенных ревью: {e}"))?;
        }
        migration.commit().map_err(|e| e.to_string())?;
        // Колонка пришла позже таблицы: у существующей БД её добавляем, у
        // свежей ошибка «duplicate column» — просто шум.
        let _ = connection.execute(
            "ALTER TABLE review_memory ADD COLUMN target_sha TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = connection.execute("ALTER TABLE review_memory ADD COLUMN base_sha TEXT NOT NULL DEFAULT ''", []);
        let _ = connection.execute("ALTER TABLE review_feedback ADD COLUMN note_id INTEGER", []);
        // `cost_log.cost` ослаблен до nullable: NULL = «цена неизвестна» (решение).
        // `CREATE TABLE IF NOT EXISTS` выше не меняет живую таблицу
        // со старой `cost REAL NOT NULL`, и вставка NULL упала бы и молча
        // проглотилась `let _`. Пересоздаём таблицу с переносом строк и индекса
        // (реальный дефект, пойман ревьювером).
        let cost_not_null: i64 = connection
            .query_row(
                "SELECT \"notnull\" FROM pragma_table_info('cost_log') WHERE name = 'cost'",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);
        if cost_not_null != 0 {
            connection
                .execute_batch(
                    "BEGIN IMMEDIATE;
                     ALTER TABLE cost_log RENAME TO cost_log_v1;
                     CREATE TABLE cost_log (
                         id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, backend TEXT NOT NULL,
                         model TEXT NOT NULL, route TEXT NOT NULL, run INTEGER,
                         input INTEGER NOT NULL, output INTEGER NOT NULL,
                         cache_read INTEGER NOT NULL, cache_write INTEGER NOT NULL, cost REAL);
                     INSERT INTO cost_log SELECT * FROM cost_log_v1;
                     DROP TABLE cost_log_v1;
                     CREATE INDEX cost_route_ts ON cost_log (route, ts);
                     COMMIT;",
                )
                .map_err(|e| format!("store: миграция cost_log: {e}"))?;
        }
        let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let has_phase: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('cost_log') WHERE name='phase')",
            [], |row| row.get(0)).map_err(|e| e.to_string())?;
        if !has_phase {
            tx.execute("ALTER TABLE cost_log ADD COLUMN phase TEXT", []).map_err(|e| e.to_string())?;
        }
        // Колонки веб-интерфейса: ручной запрос и место в очереди, идентичность
        // маршрута у расхода (имя модели провайдера её не заменяет).
        for (table, column, kind) in [
            ("cost_log", "identity", "TEXT"),
            ("review_queue", "manual", "INTEGER NOT NULL DEFAULT 0"),
            ("review_queue", "priority", "INTEGER NOT NULL DEFAULT 0"),
            ("review_queue", "updated", "TEXT"),
        ] {
            let present: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name=?2)",
                [table, column], |row| row.get(0)).map_err(|e| e.to_string())?;
            if !present {
                tx.execute(&format!("ALTER TABLE {table} ADD COLUMN {column} {kind}"), [])
                    .map_err(|e| format!("store: миграция {table}.{column}: {e}"))?;
            }
        }
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS cost_run ON cost_log (run);
             CREATE INDEX IF NOT EXISTS cost_ts ON cost_log (ts);
             CREATE INDEX IF NOT EXISTS decision_run ON decision_log (run, id);",
        ).map_err(|e| format!("store: индексы: {e}"))?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Self {
            connection: Mutex::new(connection),
            path: path.to_path_buf(),
        })
    }

    /// MR, где в сохранённых отчётах ревью есть запрещённый язык
    /// (`agr:review-cleanup`): список для очистки старых заметок. Ошибка чтения
    /// БД — не «нарушений нет»: сбой prepare/query возвращается вызывающему,
    /// чтобы очистка не молча не состоялась.
    pub fn mrs_with_language_violations(&self) -> Result<Vec<(String, String)>, String> {
        let connection = self.connection.lock().expect("store mutex");
        let mut statement = connection
            .prepare(
                "SELECT project, mr_iid, report FROM runs
                 WHERE role = 'reviewer' AND report IS NOT NULL AND report <> ''",
            )
            .map_err(|e| format!("mrs_with_language_violations: prepare: {e}"))?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| format!("mrs_with_language_violations: query: {e}"))?;
        let mut out: Vec<(String, String)> = Vec::new();
        for row in rows {
            let (project, mr, report) =
                row.map_err(|e| format!("mrs_with_language_violations: row: {e}"))?;
            // Отчёт конкретного MR может не разбираться — это не про доступность
            // БД: пропускаем, не роняем всю очистку.
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&report) else {
                continue;
            };
            let Ok(parsed) = crate::review::parse(&value) else {
                continue;
            };
            if !parsed.language_violations().is_empty()
                && !out.contains(&(project.clone(), mr.clone()))
            {
                out.push((project, mr));
            }
        }
        Ok(out)
    }

    pub fn log(&self, entry: LogEntry<'_>) {
        let connection = self.connection.lock().expect("store mutex");
        let _ = connection.execute(
            "INSERT INTO decision_log (ts, kind, role, run, data) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                now(),
                entry.kind,
                entry.role,
                entry.run,
                entry.data.to_string()
            ],
        );
    }














    pub fn repository_finish(&self,id:&str,state:&str){
        let db=self.connection.lock().expect("store mutex");let _=db.execute("UPDATE repository_requests SET state=?2 WHERE id=?1",[id,state]);
    }
    /// A restart never retries a possibly mutating task automatically.
    pub fn repository_recover(&self)->Result<Vec<Value>,String>{
        let mut db=self.connection.lock().expect("store mutex");let tx=db.transaction().map_err(|e|e.to_string())?;
        let values={let mut stmt=tx.prepare("SELECT payload FROM repository_requests WHERE state='running'").map_err(|e|e.to_string())?;
            let rows=stmt.query_map([],|r|r.get::<_,String>(0)).map_err(|e|e.to_string())?;
            rows.collect::<Result<Vec<_>,_>>().map_err(|e|e.to_string())?};
        tx.execute("UPDATE repository_requests SET state='unknown' WHERE state='running'",[]).map_err(|e|e.to_string())?;tx.commit().map_err(|e|e.to_string())?;
        values.into_iter().map(|s|serde_json::from_str(&s).map_err(|e|e.to_string())).collect()
    }

    pub fn meta_get(&self, key: &str) -> Option<String> {
        let connection = self.connection.lock().expect("store mutex");
        connection
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
                row.get(0)
            })
            .ok()
    }

    pub fn meta_set(&self, key: &str, value: &str) {
        let connection = self.connection.lock().expect("store mutex");
        let _ = connection.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [key, value],
        );
    }

    /// Проверка без захвата: запись запроса в очередь должна предшествовать отметке события.
    pub fn event_seen(&self, event_id: &str) -> Result<bool, String> {
        self.connection
            .lock()
            .expect("store mutex")
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM processed_events WHERE event_id=?)",
                [event_id],
                |r| r.get(0),
            )
            .map_err(|e| format!("processed event lookup: {e}"))
    }





    pub fn run_create(&self, role: &str, project: &str, mr_iid: &str, head_sha: &str) -> i64 {
        self.try_run_create(role, project, mr_iid, head_sha)
            .expect("run insert")
    }

    pub(crate) fn try_run_create(
        &self,
        role: &str,
        project: &str,
        mr_iid: &str,
        head_sha: &str,
    ) -> rusqlite::Result<i64> {
        let connection = self.connection.lock().expect("store mutex");
        connection.execute(
            "INSERT INTO runs (role, project, mr_iid, head_sha, state, created_ts, updated_ts) VALUES (?1, ?2, ?3, ?4, 'running', ?5, ?5)",
            rusqlite::params![role, project, mr_iid, head_sha, now()],
        )?;
        Ok(connection.last_insert_rowid())
    }

    /// Страница завершённых прогонов, новые сверху, и их общее число. Пустой
    /// фильтр не ограничивает; проект ищется по части пути, номер MR — точно.
    pub(crate) fn finished_runs(
        &self,
        project: &str,
        iid: &str,
        page: i64,
        per_page: i64,
    ) -> Result<(Vec<FinishedRun>, i64), String> {
        // Ответ в треде заводит прогон без SHA.
        const FILTER: &str = "FROM runs r WHERE r.role='reviewer' AND r.state<>'running'
            AND (?1='' OR instr(lower(r.project), lower(?1))>0) AND (?2='' OR r.mr_iid=?2)";
        let connection = self.connection.lock().expect("store mutex");
        let total: i64 = connection
            .query_row(&format!("SELECT COUNT(*) {FILTER}"), [project, iid], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let spent = |column: &str| format!("(SELECT TOTAL({column}) FROM cost_log WHERE run=r.id)");
        let mut query = connection
            .prepare(&format!(
                "SELECT r.id, r.project, r.mr_iid, r.head_sha='', r.state, r.created_ts, r.updated_ts,
                    CASE WHEN json_valid(r.report) THEN json_extract(r.report,'$.verdict') END,
                    CASE WHEN json_valid(r.report) THEN json_extract(r.report,'$.reason') END,
                    CAST({} AS INTEGER), CAST({} AS INTEGER), CAST({} AS INTEGER), {},
                    (SELECT COUNT(*) FROM cost_log WHERE run=r.id AND cost IS NULL),
                    (SELECT CAST(json_extract(data,'$.note') AS TEXT) FROM decision_log
                        WHERE run=r.id AND kind='reaction_started' LIMIT 1),
                    (SELECT COUNT(*) FROM rag_usage WHERE run=r.id)
                    {FILTER} ORDER BY r.updated_ts DESC, r.id DESC LIMIT ?3 OFFSET ?4",
                spent("input"), spent("output"), spent("cache_read"), spent("cost"),
            ))
            .map_err(|e| e.to_string())?;
        let offset = page.saturating_sub(1).max(0).saturating_mul(per_page);
        let rows = query
            .query_map(rusqlite::params![project, iid, per_page, offset], |r| {
                Ok(FinishedRun {
                    id: r.get(0)?,
                    project: r.get(1)?,
                    iid: r.get(2)?,
                    reply: r.get(3)?,
                    state: r.get(4)?,
                    started: r.get(5)?,
                    finished: r.get(6)?,
                    verdict: r.get(7)?,
                    reason: r.get(8)?,
                    input: r.get(9)?,
                    output: r.get(10)?,
                    cache_read: r.get(11)?,
                    cost: r.get(12)?,
                    unpriced: r.get(13)?,
                    note: r.get(14)?,
                    rag_calls: r.get(15)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let rows = rows.collect::<rusqlite::Result<Vec<_>>>().map_err(|e| e.to_string())?;
        Ok((rows, total))
    }

    pub fn run_finish(&self, id: i64, state: &str, report: Option<&Value>) {
        if let Err(error) = self.try_run_finish(id, state, report) {
            eprintln!("agent: запись исхода {state} прогона r{id}: {error}");
        }
    }

    pub(crate) fn try_run_finish(
        &self,
        id: i64,
        state: &str,
        report: Option<&Value>,
    ) -> rusqlite::Result<()> {
        self.connection
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .execute(
                "UPDATE runs SET state = ?2, updated_ts = ?3, report = ?4 WHERE id = ?1",
                rusqlite::params![id, state, now(), report.map(Value::to_string)],
            )?;
        Ok(())
    }

    /// `agr:mr-single-run`: kernel lock разделяется CLI и сервисом. Имя постоянно:
    /// удаление занятого файла позволило бы открыть второй inode для того же MR.
    pub(crate) fn try_review_lock(
        &self,
        project: &str,
        iid: &str,
    ) -> std::io::Result<Option<std::fs::File>> {
        if self.path == Path::new(":memory:") {
            return tempfile::tempfile().map(Some);
        }
        let mut directory = self.path.canonicalize()?.into_os_string();
        directory.push(".review-locks");
        std::fs::create_dir_all(&directory)?;
        let name = crate::sha256_hex(&format!("{project}!{iid}"));
        let lock = std::fs::File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(Path::new(&directory).join(name))?;
        match lock.try_lock() {
            Ok(()) => Ok(Some(lock)),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(error)) => Err(error),
        }
    }

    /// Свободная блокировка доказывает потерю владельца. Если SQLite отказала
    /// при отмене задачи, пробуем восстановить оставленную в файле причину.
    pub(crate) fn interrupt_orphaned_reviews(
        &self,
        project: &str,
        iid: &str,
        lock: &mut std::fs::File,
    ) -> Result<(), String> {
        use std::io::{Read, Seek};
        let has_reason = lock.metadata().map_err(|e| e.to_string())?.len() > 0;
        let mut saved = None;
        if has_reason {
            lock.rewind().map_err(|e| e.to_string())?;
            saved = serde_json::from_reader::<_, (i64, String, String)>(lock.take(16384)).ok();
        }
        let mut conn = self.connection.lock().expect("store mutex");
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let ts = now();
        if let Some((id, sha, reason)) = saved {
            tx.execute("UPDATE runs SET report=json_object('reason',?5)
                WHERE id=?1 AND project=?2 AND mr_iid=?3 AND head_sha=?4 AND role='reviewer' AND state='running'",
                rusqlite::params![id, project, iid, sha, reason]).map_err(|e|e.to_string())?;
        }
        tx.execute("UPDATE runs SET state='interrupted', updated_ts=?3,
                report=json_object('reason',COALESCE(json_extract(report,'$.reason'),?4))
             WHERE role='reviewer' AND project=?1 AND mr_iid=?2 AND head_sha<>'' AND state='running'",
            rusqlite::params![project, iid, ts, "Исполнитель остановился до записи итога ревью."]).map_err(|e|e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        if has_reason {
            lock.set_len(0)
                .and_then(|()| lock.rewind())
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// После потери процесса Drop не выполняется. При запуске сервиса проверяем
    /// только формальные ревью и пропускаем MR, которым ещё владеет другой процесс.
    pub fn recover_interrupted_reviews(&self) -> Result<(), String> {
        let mrs = {
            let conn = self.connection.lock().expect("store mutex");
            let mut query = conn
                .prepare(
                    "SELECT DISTINCT project, mr_iid FROM runs
                WHERE role='reviewer' AND state='running' AND head_sha<>''",
                )
                .map_err(|e| e.to_string())?;
            let rows = query
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| e.to_string())?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .map_err(|e| e.to_string())?
        };
        for (project, iid) in mrs {
            if let Some(mut lock) = self
                .try_review_lock(&project, &iid)
                .map_err(|e| e.to_string())?
            {
                self.interrupt_orphaned_reviews(&project, &iid, &mut lock)?;
            }
        }
        Ok(())
    }

    /// Неудачные прогоны на пару MR + head SHA: сколько и когда последний
    /// (`agr:review-retry`). Каждая строка завершившегося сбоем или прерванного
    /// ревью расходует одну попытку.
    pub fn run_failures(&self, project: &str, mr_iid: &str, head_sha: &str) -> (usize, i64) {
        let connection = self.connection.lock().expect("store mutex");
        connection
            .query_row(
                "SELECT COUNT(*), COALESCE(MAX(updated_ts), 0) FROM runs
                 WHERE project = ?1 AND mr_iid = ?2 AND head_sha = ?3 AND role = 'reviewer'
                   AND state IN ('failed', 'interrupted')",
                rusqlite::params![project, mr_iid, head_sha],
                |row| Ok((row.get::<_, i64>(0)? as usize, row.get::<_, i64>(1)?)),
            )
            .unwrap_or((0, 0))
    }

    /// Неудачи по всем парам MR + head SHA одним запросом — посев счётчика
    /// атомов повтора в LTLf-мониторе при старте (`agr:temporal`): атомы не
    /// должны быть слабее `run_failures` после рестарта. Ключи — проект, id
    /// MR и SHA без склейки: склейку в ключ трейса делает вызывающий.
    pub fn failure_counts(&self) -> Vec<(String, String, String, usize, i64)> {
        let connection = self.connection.lock().expect("store mutex");
        let mut statement = connection
            .prepare(
                "SELECT project, mr_iid, head_sha, COUNT(*), MAX(updated_ts) FROM runs
                 WHERE role = 'reviewer' AND state IN ('failed', 'interrupted') GROUP BY project, mr_iid, head_sha",
            )
            .expect("failure_counts prepare");
        statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)? as usize,
                    row.get::<_, i64>(4)?,
                ))
            })
            .expect("failure_counts query")
            .filter_map(Result::ok)
            .collect()
    }



    /// Заметок за последний час: лимит публикации считает журнал
    /// (`agr:review-publish`).
    pub fn notes_last_hour(&self) -> usize {
        let connection = self.connection.lock().expect("store mutex");
        connection
            .query_row(
                "SELECT COUNT(*) FROM decision_log WHERE kind = 'note_posted' AND ts > ?1",
                [now().saturating_sub(3600)],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0) as usize
    }

    /// Ответов по префильтру за последний час: лимит инициатив считает журнал
    /// (`agr:direct-answer`); жёсткие триггеры им не режутся.
    pub fn prefilter_answers_last_hour(&self) -> usize {
        let connection = self.connection.lock().expect("store mutex");
        connection
            .query_row(
                "SELECT COUNT(*) FROM decision_log
                 WHERE kind = 'answer_started' AND ts > ?1 AND data LIKE '%\"source\":\"prefilter\"%'",
                [now().saturating_sub(3600)],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0) as usize
    }

    /// Последние записи журнала, свежие первыми: контекст статуса агента
    /// (`agr:direct-answer`).
    pub fn recent_log(&self, limit: usize) -> Vec<(String, Value)> {
        let connection = self.connection.lock().expect("store mutex");
        let mut statement = connection
            .prepare("SELECT kind, data FROM decision_log ORDER BY id DESC LIMIT ?1")
            .expect("recent log select");
        let rows = statement
            .query_map(rusqlite::params![limit as i64], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .expect("recent log query");
        rows.filter_map(Result::ok)
            .map(|(kind, data)| (kind, serde_json::from_str(&data).unwrap_or(Value::Null)))
            .collect()
    }


    pub fn review_memory_save(&self, memory: &ReviewMemory) {
        let connection = self.connection.lock().expect("store mutex");
        let _ = connection.execute(
            "INSERT OR REPLACE INTO review_memory (key, project, mr_iid, head_sha, target_sha, verdict, review_id, report, published, created_ts, base_sha)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            rusqlite::params![
                memory.key, memory.project, memory.mr_iid, memory.head_sha, memory.target_sha,
                memory.verdict, memory.review_id, memory.report.to_string(),
                memory.published.to_string(), memory.created_ts, memory.base_sha
            ],
        );
    }

    /// Последнее ревью MR независимо от ключа: повторное ревью начинает с него
    /// (`req:review-context`).
    pub fn review_memory_latest(&self, project: &str, mr_iid: &str) -> Option<ReviewMemory> {
        let connection = self.connection.lock().expect("store mutex");
        connection
            .query_row(
                "SELECT key, project, mr_iid, head_sha, target_sha, verdict, review_id, report, published, created_ts, base_sha
                 FROM review_memory WHERE project = ?1 AND mr_iid = ?2 ORDER BY created_ts DESC LIMIT 1",
                [project, mr_iid],
                parse_memory,
            )
            .ok()
    }

    pub fn save_file_reads(&self, ctx: &crate::tools::RunContext, base: &str, rules: &str,
        version: u32, reads: &[crate::evidence::ReadSpan]) -> rusqlite::Result<()> {
        if reads.is_empty() || base.is_empty() { return Ok(()); }
        self.connection.lock().expect("store mutex").execute(
            "INSERT OR REPLACE INTO review_file_reads VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            rusqlite::params![ctx.project, ctx.mr_iid, base, rules, version, ctx.run,
                ctx.review_id, ctx.head_sha, serde_json::json!(reads).to_string()])?;
        Ok(())
    }

    /// Старые отчёты содержат фактические границы окон, но не длину исходного файла.
    pub fn file_read_history(&self, project: &str, iid: &str, base: &str, rules: &str,
        version: u32) -> rusqlite::Result<Vec<(String, Vec<crate::evidence::ReadSpan>)>> {
        let conn = self.connection.lock().expect("store mutex");
        let scope = rusqlite::params![project, iid, base, rules, version];
        // Сохраняем старый манифест до замены review_memory следующим прогоном того же SHA.
        conn.execute(
            "INSERT OR IGNORE INTO review_file_reads
             SELECT project, mr_iid, base_sha, ?4, ?5, 0, key, head_sha, json_extract(report,'$.coverage.reads')
             FROM review_memory WHERE project=?1 AND mr_iid=?2 AND base_sha=?3 AND
               key=project||'!'||mr_iid||'|'||head_sha||'|'||target_sha||'|'||?4||'|v'||?5
               AND json_type(report,'$.coverage.reads')='array'
               AND json_type(report,'$.coverage.line_gaps') IS NULL", scope)?;
        let mut query = conn.prepare(
            "SELECT head, reads, phase FROM review_file_reads
             WHERE project=?1 AND iid=?2 AND base=?3 AND rules=?4 AND version=?5")?;
        let batches = query.query_map(scope, |r| Ok((
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?
        )))?;
        let mut history = Vec::new();
        for row in batches {
            let (head, batch, phase) = row?;
            if let Ok(mut reads) = serde_json::from_str::<Vec<crate::evidence::ReadSpan>>(&batch) {
                for span in &mut reads {
                    if span.review_id.is_empty() { span.review_id.clone_from(&phase); }
                }
                history.push((head, reads));
            }
        }
        Ok(history)
    }

    /// Пути, прочитанные непосредственно в прежних проходах с той же базой MR,
    /// теми же соглашениями и версией роли ревьювера.
    pub fn coverage_history(
        &self,
        project: &str,
        iid: &str,
        base: &str,
        conventions: &str,
        role_version: u32,
    ) -> Vec<(String, Vec<String>)> {
        self.coverage_history_at(project, iid, base, "", conventions, role_version)
    }

    /// Отчёты того же head остаются в runs после замены review_memory.
    /// У ранних записей параметры прогона подтверждает его файловый манифест.
    pub(crate) fn coverage_history_at(
        &self,
        project: &str,
        iid: &str,
        base: &str,
        head: &str,
        conventions: &str,
        role_version: u32,
    ) -> Vec<(String, Vec<String>)> {
        let connection = self.connection.lock().expect("store mutex");
        let mut query = connection
            .prepare(
                "WITH history AS (
                    SELECT head_sha, report FROM review_memory
                    WHERE project=?1 AND mr_iid=?2 AND base_sha=?3
                      AND key=project||'!'||mr_iid||'|'||head_sha||'|'||target_sha||'|'||?5||'|v'||?6
                    UNION ALL
                    SELECT r.head_sha, r.report FROM runs r
                    WHERE r.project=?1 AND r.mr_iid=?2 AND r.head_sha=?4 AND r.role='reviewer'
                      AND r.state='done' AND r.report IS NOT NULL AND json_extract(r.report,'$.coverage.base_sha')=?3
                      AND ((json_extract(r.report,'$.coverage.rules_sha')=?5 AND json_extract(r.report,'$.coverage.role_version')=?6)
                        OR (json_type(r.report,'$.coverage.rules_sha') IS NULL AND EXISTS (
                              SELECT 1 FROM review_file_reads f WHERE f.project=?1 AND f.iid=?2 AND f.base=?3
                              AND f.rules=?5 AND f.version=?6 AND f.head=?4 AND f.run=r.id)))
                 )
                 SELECT DISTINCT head_sha, COALESCE(json_extract(report,'$.coverage.path_evidence'),
                    json_extract(report,'$.coverage.directly_read_paths'), CASE WHEN COALESCE(json_extract(report,'$.coverage.inherited'),0)=0
                    THEN json_extract(report,'$.coverage.fully_read_paths') END) FROM history",
            )
            .expect("coverage history");
        query
            .query_map(
                rusqlite::params![project, iid, base, head, conventions, role_version],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .expect("coverage history query")
            .filter_map(Result::ok)
            .filter_map(|(sha, paths)| Some((sha, serde_json::from_str(&paths).ok()?)))
            .collect()
    }

    pub fn review_memory_get(&self, key: &str) -> Option<ReviewMemory> {
        let connection = self.connection.lock().expect("store mutex");
        connection
            .query_row(
                "SELECT key, project, mr_iid, head_sha, target_sha, verdict, review_id, report, published, created_ts, base_sha
                 FROM review_memory WHERE key = ?1",
                [key],
                parse_memory,
            )
            .ok()
    }

    pub fn enqueue_mr_comment(&self, project: &str, iid: &str, note: i64) -> Result<(), String> {
        self.connection.lock().expect("store mutex").execute(
            "INSERT OR IGNORE INTO mr_comment_inbox(note_id,project,iid) VALUES (?1,?2,?3)",
            rusqlite::params![note, project, iid],
        ).map(|_| ()).map_err(|e| e.to_string())
    }

    pub fn pending_mr_comments(&self) -> Result<Vec<(String, String, i64)>, String> {
        let db = self.connection.lock().expect("store mutex");
        let mut stmt = db.prepare("SELECT project,iid,note_id FROM mr_comment_inbox ORDER BY note_id")
            .map_err(|e| e.to_string())?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    pub fn finish_mr_comment(&self, note: i64) -> Result<(), String> {
        self.connection.lock().expect("store mutex").execute("DELETE FROM mr_comment_inbox WHERE note_id=?1", [note])
            .map(|_| ()).map_err(|e| e.to_string())
    }

    /// MR из недавних ревью (`agr:review-reactions`): свежие по последнему
    /// ревью первыми.
    pub fn review_memory_recent(&self, since_ts: i64, limit: usize) -> Vec<(String, String)> {
        let connection = self.connection.lock().expect("store mutex");
        let mut statement = connection
            .prepare(
                "SELECT project, mr_iid, MAX(created_ts) AS latest FROM review_memory \
                 WHERE created_ts > ?1 GROUP BY project, mr_iid ORDER BY latest DESC LIMIT ?2",
            )
            .expect("review_memory_recent prepare");
        statement
            .query_map(rusqlite::params![since_ts, limit as i64], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .expect("review_memory_recent query")
            .filter_map(Result::ok)
            .collect()
    }

    /// Взятие заметки и строка реакции переживают отказ записи вместе.
    pub(crate) fn claim_reaction(
        &self,
        note: &str,
        project: &str,
        iid: &str,
    ) -> rusqlite::Result<Option<i64>> {
        let mut conn = self.connection.lock().expect("store mutex");
        let tx = conn.transaction()?;
        if tx.execute(
            "INSERT OR IGNORE INTO processed_events(event_id,ts) VALUES (?1,?2)",
            rusqlite::params![format!("mr-note:{note}"), now()],
        )? == 0
        {
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO runs (role, project, mr_iid, head_sha, state, created_ts, updated_ts)
            VALUES ('reviewer',?1,?2,'','running',?3,?3)",
            rusqlite::params![project, iid, now()],
        )?;
        let run = tx.last_insert_rowid();
        tx.commit()?;
        Ok(Some(run))
    }

    pub(crate) fn deferred_review(&self, note: &str) -> rusqlite::Result<Option<String>> {
        self.connection
            .lock()
            .expect("store mutex")
            .query_row(
                "SELECT deferred_review FROM mr_comment_inbox WHERE note_id=?1",
                [note],
                |r| r.get(0),
            )
            .optional()
            .map(Option::flatten)
    }

    /// Отложенная реакция и доступность той же заметки для повтора — одна транзакция.
    pub(crate) fn defer_reaction(
        &self,
        run: i64,
        note: &str,
        state: &str,
        reason: &str,
        decision: Option<&str>,
    ) -> rusqlite::Result<()> {
        let mut conn = self.connection.lock().expect("store mutex");
        let tx = conn.transaction()?;
        if let Some(decision) = decision {
            tx.execute(
                "INSERT INTO mr_comment_inbox(note_id,project,iid,deferred_review)
                SELECT ?2,project,mr_iid,?3 FROM runs WHERE id=?1
                ON CONFLICT(note_id) DO UPDATE SET deferred_review=excluded.deferred_review",
                rusqlite::params![run, note, decision],
            )?;
        }
        tx.execute(
            "UPDATE runs SET state=?2, updated_ts=?3, report=json_object('reason',?4) WHERE id=?1",
            rusqlite::params![run, state, now(), reason],
        )?;
        tx.execute(
            "DELETE FROM processed_events WHERE event_id=?1",
            [format!("mr-note:{note}")],
        )?;
        tx.commit()
    }

    /// Чужая заметка в треде обработана: каждая — один раз (`agr:review-reactions`).
    pub fn mark_reply_seen(&self, note_id: &str) -> bool {
        let connection = self.connection.lock().expect("store mutex");
        connection
            .execute(
                "INSERT OR IGNORE INTO processed_events (event_id, ts) VALUES (?1, ?2)",
                rusqlite::params![format!("mr-note:{note_id}"), now()],
            )
            .map(|inserted| inserted == 1)
            .unwrap_or(false)
    }

    /// Заметка уже обработана — без записи: скан реакций пропускает такие до
    /// монитора трейса, иначе каждый цикл заново «берёт» старые ответы треда
    /// и монитор шумит нарушением `reply-handled-once` (`agr:review-reactions`).
    pub fn reply_seen(&self, note_id: &str) -> bool {
        let connection = self.connection.lock().expect("store mutex");
        connection
            .query_row(
                "SELECT 1 FROM processed_events WHERE event_id = ?1",
                [format!("mr-note:{note_id}")],
                |_| Ok(()),
            )
            .is_ok()
    }

    /// Снятие отметки: реакция упала по недоступности модели — заметка
    /// подберётся следующим циклом.
    pub fn unmark_reply_seen(&self, note_id: &str) {
        let connection = self.connection.lock().expect("store mutex");
        let _ = connection.execute(
            "DELETE FROM processed_events WHERE event_id = ?1",
            [format!("mr-note:{note_id}")],
        );
    }

    /// Пауза, поставленная из веб-интерфейса; переживает рестарт.
    pub fn web_paused(&self) -> bool {
        self.meta_get("web_paused").as_deref() == Some("1")
    }

    /// Ошибка записи возвращается: «пауза» без записи — ложь пользователю.
    pub fn set_web_paused(&self, paused: bool) -> Result<(), String> {
        self.connection
            .lock()
            .expect("store mutex")
            .execute(
                "INSERT INTO meta (key, value) VALUES ('web_paused', ?1)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [if paused { "1" } else { "0" }],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Человек снял эту ревизию с ревью: до нового коммита или ручного запроса
    /// наблюдение её не берёт. `project` — путь из `references.full`.
    pub fn skip_review(&self, project: &str, iid: &str, head_sha: &str) -> Result<(), String> {
        self.connection
            .lock()
            .expect("store mutex")
            .execute(
                "INSERT INTO review_skip (project, iid, head_sha, ts) VALUES (?1, ?2, ?3, ?4)
                    ON CONFLICT(project, iid) DO UPDATE SET head_sha = excluded.head_sha, ts = excluded.ts",
                rusqlite::params![project, iid, head_sha, now()],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn review_skipped(&self, project: &str, iid: &str, head_sha: &str) -> bool {
        self.connection
            .lock()
            .expect("store mutex")
            .query_row(
                "SELECT 1 FROM review_skip WHERE project = ?1 AND iid = ?2 AND head_sha = ?3",
                [project, iid, head_sha],
                |_| Ok(()),
            )
            .is_ok()
    }

    /// MR и ревизии прогонов задачи: что отметить пропущенным при прерывании.
    pub(crate) fn run_targets(&self, runs: &[i64]) -> Result<Vec<(String, String, String)>, String> {
        let connection = self.connection.lock().expect("store mutex");
        let mut query = connection
            .prepare("SELECT project, mr_iid, head_sha FROM runs WHERE id = ?1 AND head_sha <> ''")
            .map_err(|e| e.to_string())?;
        let mut targets = Vec::new();
        for run in runs {
            let rows = query
                .query_map([run], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(|e| e.to_string())?;
            for row in rows {
                targets.push(row.map_err(|e| e.to_string())?);
            }
        }
        Ok(targets)
    }

    /// Прогоны прерванной задачи, не закрытые владельцем (реплика в треде).
    pub(crate) fn cancel_runs(&self, runs: &[i64]) {
        let connection = self.connection.lock().expect("store mutex");
        for run in runs {
            if let Err(error) = connection.execute(
                "UPDATE runs SET state = 'cancelled', updated_ts = ?2 WHERE id = ?1 AND state = 'running'",
                rusqlite::params![run, now()],
            ) {
                eprintln!("agent: запись прерывания прогона r{run}: {error}");
            }
        }
    }

    /// Расход прогонов задачи, последний вызванный инструмент и ответившая модель.
    pub(crate) fn runs_spent(&self, runs: &[i64]) -> Result<Spent, String> {
        let mut spent = Spent::default();
        if runs.is_empty() {
            return Ok(spent);
        }
        // Номера — целые из `runs.id`, подстановка в текст запроса безопасна.
        let ids = runs.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
        let connection = self.connection.lock().expect("store mutex");
        connection
            .query_row(
                &format!(
                    "SELECT COUNT(*), COALESCE(SUM(input),0), COALESCE(SUM(output),0),
                        COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0),
                        TOTAL(cost), COALESCE(SUM(cost IS NULL),0)
                        FROM cost_log WHERE run IN ({ids})"
                ),
                [],
                |r| {
                    spent.calls = r.get(0)?;
                    spent.input = r.get(1)?;
                    spent.output = r.get(2)?;
                    spent.cache_read = r.get(3)?;
                    spent.cache_write = r.get(4)?;
                    spent.cost = r.get(5)?;
                    spent.unpriced = r.get(6)?;
                    Ok(())
                },
            )
            .map_err(|e| e.to_string())?;
        spent.model = connection
            .query_row(
                &format!("SELECT model FROM cost_log WHERE run IN ({ids}) ORDER BY id DESC LIMIT 1"),
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        spent.tool = connection
            .query_row(
                &format!(
                    "SELECT json_extract(data,'$.tool') FROM decision_log
                        WHERE run IN ({ids}) AND kind='tool_call' ORDER BY id DESC LIMIT 1"
                ),
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?
            .flatten();
        Ok(spent)
    }

    /// Расход с `since` по идентичности маршрута, бэкенду и имени модели.
    pub(crate) fn model_usage(&self, since: i64) -> Result<Vec<ModelUsage>, String> {
        let connection = self.connection.lock().expect("store mutex");
        let mut query = connection
            .prepare(
                "SELECT identity, backend, model, COUNT(*), SUM(input), SUM(output),
                    SUM(cache_read), SUM(cache_write), TOTAL(cost), SUM(cost IS NULL)
                    FROM cost_log WHERE ts >= ?1 GROUP BY identity, backend, model
                    ORDER BY backend, model",
            )
            .map_err(|e| e.to_string())?;
        let rows = query
            .query_map([since], |r| {
                Ok(ModelUsage {
                    identity: r.get(0)?,
                    backend: r.get(1)?,
                    model: r.get(2)?,
                    calls: r.get(3)?,
                    input: r.get(4)?,
                    output: r.get(5)?,
                    cache_read: r.get(6)?,
                    cache_write: r.get(7)?,
                    cost: r.get(8)?,
                    unpriced: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| e.to_string())
    }

    /// Меняется при каждой записи расхода модели и обращения к RAG: по нему
    /// страница моделей узнаёт, что пора перечитать данные.
    pub(crate) fn usage_revision(&self) -> Result<i64, String> {
        self.connection
            .lock()
            .expect("store mutex")
            .query_row(
                "SELECT COALESCE((SELECT MAX(id) FROM cost_log),0) + COALESCE((SELECT MAX(id) FROM rag_usage),0)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())
    }

    /// Обращение модели к индексу знаний: `rag` — имя индекса (у ответа из
    /// нескольких — первый, давший документы, иначе `-`), `query` уже без секретов.
    pub(crate) fn rag_log(&self, entry: &RagCall<'_>) {
        let connection = self.connection.lock().expect("store mutex");
        let _ = connection.execute(
            "INSERT INTO rag_usage (ts, rag, source, run, query, results, chars, ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            rusqlite::params![now(), entry.rag, entry.source, entry.run, entry.query, entry.results, entry.chars, entry.ms],
        );
    }

    /// Обращения к RAG с `since` по индексам: вызовы, пустые ответы, документы,
    /// символы, время.
    pub(crate) fn rag_usage(&self, since: i64) -> Result<Vec<RagUsage>, String> {
        let connection = self.connection.lock().expect("store mutex");
        let mut query = connection
            .prepare(
                "SELECT rag, COUNT(*), SUM(results = 0), SUM(results), SUM(chars), SUM(ms), MAX(ts)
                    FROM rag_usage WHERE ts >= ?1 GROUP BY rag ORDER BY rag",
            )
            .map_err(|e| e.to_string())?;
        let rows = query
            .query_map([since], |r| {
                Ok(RagUsage {
                    rag: r.get(0)?,
                    calls: r.get(1)?,
                    empty: r.get(2)?,
                    results: r.get(3)?,
                    chars: r.get(4)?,
                    ms: r.get(5)?,
                    last: r.get(6)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(|e| e.to_string())
    }

    /// Последние обращения к RAG для страницы моделей.
    pub(crate) fn rag_recent(&self, limit: i64) -> Result<Vec<RagRecent>, String> {
        let connection = self.connection.lock().expect("store mutex");
        let mut query = connection
            .prepare("SELECT ts, rag, source, run, query, results FROM rag_usage ORDER BY id DESC LIMIT ?1")
            .map_err(|e| e.to_string())?;
        let rows = query
            .query_map([limit], |r| {
                Ok(RagRecent { ts: r.get(0)?, rag: r.get(1)?, source: r.get(2)?, run: r.get(3)?, query: r.get(4)?, results: r.get(5)? })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(|e| e.to_string())
    }

    /// Стоимость запроса (`agr:model-routes`): метрики читают её, а не ответ API.
    /// Модели, которые отвечали в прогоне, в порядке первого ответа
    /// (`agr:model-fallback`): имя — как его назвал провайдер.
    pub fn run_models(&self, run: i64) -> Vec<String> {
        let connection = self.connection.lock().expect("store mutex");
        let Ok(mut query) = connection
            .prepare("SELECT model FROM cost_log WHERE run = ?1 GROUP BY model ORDER BY min(id)")
        else {
            return vec![];
        };
        query
            .query_map([run], |row| row.get(0))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    pub fn cost_log(
        &self,
        backend: &str,
        model: &str,
        route: &str,
        run: Option<i64>,
        usage: &crate::llm::Usage,
        cost: Option<f64>,
    ) {
        self.cost_log_phase(None, None, backend, model, route, run, usage, cost);
    }

    pub(crate) fn cost_log_phase(
        &self, phase: Option<&str>, identity: Option<&str>, backend: &str, model: &str, route: &str,
        run: Option<i64>, usage: &crate::llm::Usage, cost: Option<f64>,
    ) {
        let connection = self.connection.lock().expect("store mutex");
        let _ = connection.execute(
            "INSERT INTO cost_log (ts, backend, model, route, run, input, output, cache_read, cache_write, cost, phase, identity)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            rusqlite::params![now(), backend, model, route, run, usage.input as i64, usage.output as i64, usage.cache_read as i64, usage.cache_write as i64, cost, phase, identity],
        );
    }
}

fn parse_memory(row: &rusqlite::Row<'_>) -> rusqlite::Result<ReviewMemory> {
    Ok(ReviewMemory {
        key: row.get(0)?,
        project: row.get(1)?,
        mr_iid: row.get(2)?,
        head_sha: row.get(3)?,
        target_sha: row.get(4)?,
        base_sha: row.get(10)?,
        verdict: row.get(5)?,
        review_id: row.get(6)?,
        report: serde_json::from_str(&row.get::<_, String>(7)?).unwrap_or(Value::Null),
        published: serde_json::from_str(&row.get::<_, String>(8)?).unwrap_or(Value::Null),
        created_ts: row.get(9)?,
    })
}

#[cfg(test)]
mod tests {


    use super::*;
    use serde_json::json;

    /// `agr:review-summary`: модели прогона — по порядку первого ответа, без повторов,
    /// чужой прогон не примешивается.
    #[test]
    fn lists_the_models_that_answered_a_run_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("s.sqlite3")).unwrap();
        let usage = crate::llm::Usage::default();
        for (model, run) in [
            ("glm-4.7", 5),
            ("Claude-Opus 5.5", 5),
            ("glm-4.7", 5),
            ("x", 6),
        ] {
            store.cost_log("claude", model, "review", Some(run), &usage, Some(0.0));
        }
        assert_eq!(store.run_models(5), vec!["glm-4.7", "Claude-Opus 5.5"]);
        assert!(store.run_models(9).is_empty());
    }

    /// `agr:review-cleanup`: сбой чтения БД в `mrs_with_language_violations` —
    /// ошибка, а не пустой список: вызывающий отличит «нарушений нет» от
    /// «БД недоступна».
    #[test]
    fn mrs_with_language_violations_fails_loudly_on_a_bad_query() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sqlite3");
        let store = Store::open(&path).unwrap();
        // Уроним таблицу runs: prepare/query упадёт, а не вернёт пусто.
        {
            let connection = store.connection.lock().unwrap();
            connection.execute("DROP TABLE runs", []).unwrap();
        }
        assert!(store.mrs_with_language_violations().is_err());
    }

    /// `agr:review-cleanup`: пустая БД — Ok с пустым списком, не ошибка.
    #[test]
    fn mrs_with_language_violations_is_ok_empty_on_a_fresh_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("s.sqlite3")).unwrap();
        assert_eq!(store.mrs_with_language_violations().unwrap(), Vec::new());
    }

    /// `agr:review-benchmark` (миграция): существующая БД со старой
    /// `cost REAL NOT NULL` пересоздаётся — вставка NULL («цена неизвестна»)
    /// не падает и не глотается. Свежая БД уже nullable.
    #[test]
    fn migrates_cost_log_cost_to_nullable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sqlite3");
        // Старая БД: cost_log с cost REAL NOT NULL и одной строкой.
        {
            let connection = rusqlite::Connection::open(&path).unwrap();
            connection
                .execute_batch(
                    "CREATE TABLE cost_log (
                         id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, backend TEXT NOT NULL,
                         model TEXT NOT NULL, route TEXT NOT NULL, run INTEGER,
                         input INTEGER NOT NULL, output INTEGER NOT NULL,
                         cache_read INTEGER NOT NULL, cache_write INTEGER NOT NULL, cost REAL NOT NULL);
                     INSERT INTO cost_log (ts, backend, model, route, run, input, output, cache_read, cache_write, cost)
                     VALUES (1, 'claude', 'm', 'review', 1, 1, 1, 0, 0, 1.5);",
                )
                .unwrap();
        }
        let store = Store::open(&path).unwrap();
        // Вставка NULL не должна падать: колонка мигрировала в nullable.
        let usage = crate::llm::Usage::default();
        store.cost_log("claude", "m", "review", Some(2), &usage, None);
        // Старая строка пережила пересоздание, значение стоимости цело.
        let connection = rusqlite::Connection::open(&path).unwrap();
        let count: i64 = connection
            .query_row("SELECT count(*) FROM cost_log", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2, "старая строка + новая NULL-строка");
        let nullable: i64 = connection
            .query_row(
                "SELECT \"notnull\" FROM pragma_table_info('cost_log') WHERE name = 'cost'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(nullable, 0, "cost теперь nullable");
    }




    #[test]
    fn stores_review_memory_by_key_and_latest() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("s.sqlite3")).unwrap();
        let memory = ReviewMemory {
            key: "k1".into(),
            project: "group/service".into(),
            mr_iid: "42".into(),
            head_sha: "abc".into(),
            base_sha: "base".into(),
            target_sha: "tgt9".into(),
            verdict: "changes_requested".into(),
            review_id: "r1".into(),
            report: json!({"verdict": "changes_requested"}),
            published: json!([]),
            created_ts: 1,
        };
        store.review_memory_save(&memory);
        let stored = store.review_memory_get("k1").unwrap();
        assert_eq!(stored.verdict, "changes_requested");
        // `agr:review-memory`: target SHA хранится полем — наблюдение сверяет
        // его при отборе (`req:review-attention`).
        assert_eq!(stored.target_sha, "tgt9");
        let newer = ReviewMemory {
            key: "k2".into(),
            created_ts: 2,
            ..memory
        };
        store.review_memory_save(&newer);
        assert_eq!(
            store.review_memory_latest("group/service", "42").unwrap().key,
            "k2"
        );
    }

    /// `agr:mr-single-run`: открытие журнала ожидает короткую запись другого процесса.
    #[test]
    fn opens_the_store_while_another_writer_finishes() {
        use std::{sync::mpsc, thread, time::Duration};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.sqlite");
        let store = Store::open(&path).unwrap();
        let mut conn = store.connection.lock().unwrap();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).unwrap();
        let (started, opening) = mpsc::channel();
        let (opened, result) = mpsc::channel();
        thread::scope(|scope| {
            scope.spawn(|| {
                started.send(()).unwrap();
                opened.send(Store::open(&path)).unwrap();
            });
            opening.recv().unwrap();
            assert!(matches!(
                result.recv_timeout(Duration::from_millis(100)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ));
            tx.commit().unwrap();
            assert!(result.recv_timeout(Duration::from_secs(5)).unwrap().is_ok());
        });
    }

    /// `agr:mr-single-run`, `agr:review-retry`: рестарт завершает потерянное
    /// ревью один раз. Параллельный CLI, реакция и другие роли сохраняют свои состояния.
    #[test]
    fn recovers_only_formal_reviews_after_their_owner_has_gone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.sqlite");
        let store = Store::open(&path).unwrap();
        let lock = store.try_review_lock("g/s", "5").unwrap().unwrap();
        let run = store.run_create("reviewer", "g/s", "5", "dab6abc");
        let reaction = store.run_create("reviewer", "g/s", "5", "");
        let other = store.run_create("other", "g/s", "5", "dab6abc");
        let restarted = Store::open(&path).unwrap();
        let state = |id| {
            restarted
                .connection
                .lock()
                .unwrap()
                .query_row("SELECT state FROM runs WHERE id=?1", [id], |r| {
                    r.get::<_, String>(0)
                })
                .unwrap()
        };
        restarted.recover_interrupted_reviews().unwrap();
        assert_eq!(state(run), "running");
        assert!(restarted.try_review_lock("g/s", "5").unwrap().is_none());
        drop(lock);
        restarted.recover_interrupted_reviews().unwrap();
        restarted.recover_interrupted_reviews().unwrap();
        assert_eq!(state(run), "interrupted");
        let (count, last) = restarted.run_failures("g/s", "5", "dab6abc");
        assert_eq!(count, 1);
        assert!(last > 0);
        assert_eq!(restarted.failure_counts(), [("g/s".into(), "5".into(), "dab6abc".into(), 1, last)]);
        assert_eq!(state(reaction), "running");
        assert_eq!(state(other), "running");
    }

    /// `agr:review-coverage`: полное чтение засчитывается только при совпадении версии роли и соглашений.
    #[test]
    fn coverage_history_requires_matching_role_and_conventions() {
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let memory = ReviewMemory {
            key: "team/project!3|abc|target|rules|v8".into(),
            project: "team/project".into(), mr_iid: "3".into(),
            head_sha: "abc".into(), base_sha: "base".into(), target_sha: "target".into(),
            verdict: "inconclusive".into(), review_id: "r1".into(), created_ts: 1,
            report: json!({"coverage": {"fully_read_paths": ["src/main.rs"]}}), published: json!({}),
        };
        store.review_memory_save(&memory);
        let history = |rules, version| store.coverage_history("team/project", "3", "base", rules, version);
        assert!(history("rules", 9).is_empty());
        assert!(history("new-rules", 8).is_empty());
        assert_eq!(history("rules", 8), vec![("abc".into(), vec!["src/main.rs".into()])]);
    }

    /// `agr:review-reactions`: недавние ревью — свежие MR первыми, окно по
    /// времени; отметка «обработано» одна на заметку и снимается.
    #[test]
    fn lists_recently_reviewed_mrs_and_marks_a_reply_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("s.sqlite3")).unwrap();
        let memory = ReviewMemory {
            key: "k1".into(),
            project: "group/service".into(),
            mr_iid: "42".into(),
            head_sha: "abc".into(),
            base_sha: String::new(),
            target_sha: String::new(),
            verdict: "changes_requested".into(),
            review_id: "r1".into(),
            report: json!({}),
            published: json!([]),
            created_ts: 100,
        };
        store.review_memory_save(&memory);
        let other = ReviewMemory {
            key: "k2".into(),
            project: "group/scripts".into(),
            mr_iid: "7".into(),
            created_ts: 200,
            ..memory.clone()
        };
        store.review_memory_save(&other);
        // Окно с 150: старое ревью не попадает, свежий MR — первым.
        assert_eq!(
            store.review_memory_recent(150, 10),
            vec![("group/scripts".to_string(), "7".to_string())]
        );
        assert_eq!(store.review_memory_recent(50, 10).len(), 2);

        assert!(!store.reply_seen("note-1"), "до отметки — не обработана");
        assert!(store.mark_reply_seen("note-1"));
        assert!(
            store.reply_seen("note-1"),
            "`agr:review-reactions`: проверка без записи"
        );
        assert!(!store.mark_reply_seen("note-1"), "повтор — уже обработана");
        store.unmark_reply_seen("note-1");
        assert!(
            !store.reply_seen("note-1"),
            "после снятия — снова не обработана"
        );
        assert!(
            store.mark_reply_seen("note-1"),
            "после снятия — снова можно"
        );
    }

    /// `agr:review-retry`: неудачи считаются по паре MR + head SHA; `model_down`
    /// и чужие состояния попыткой не считаются, другой SHA — счётчик с нуля.
    #[test]
    fn counts_failed_runs_per_mr_and_sha() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("s.sqlite3")).unwrap();
        let first = store.run_create("reviewer", "group/service", "42", "abc");
        let second = store.run_create("reviewer", "group/service", "42", "abc");
        let other_sha = store.run_create("reviewer", "group/service", "42", "def");
        store.run_finish(first, "failed", None);
        store.run_finish(second, "model_down", None);
        store.run_finish(other_sha, "failed", None);
        let (failures, _) = store.run_failures("group/service", "42", "abc");
        assert_eq!(failures, 1, "model_down попыткой не считается");
        assert_eq!(store.run_failures("group/service", "42", "def").0, 1);
        assert_eq!(store.run_failures("group/service", "43", "abc").0, 0);
        // Успех сбрасывать счётчик не обязан: память ревью исключает MR раньше.
        let third = store.run_create("reviewer", "group/service", "42", "abc");
        store.run_finish(third, "done", Some(&json!({"verdict": "pass"})));
        assert_eq!(store.run_failures("group/service", "42", "abc").0, 1);
    }

    /// `agr:temporal`: посев счётчика монитора одним запросом — те же пары и
    /// те же счётчики, что у `run_failures`, без обхода по одному.
    #[test]
    fn failure_counts_seed_the_monitor_from_the_journal() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("s.sqlite3")).unwrap();
        let failed = store.run_create("reviewer", "group/service", "42", "abc");
        store.run_finish(failed, "failed", None);
        let down = store.run_create("reviewer", "group/service", "42", "abc");
        store.run_finish(down, "model_down", None);
        for (role, state) in [("reviewer", "busy"), ("other", "failed"), ("reviewer", "interrupted")] {
            let run = store.run_create(role, "group/service", "42", "abc");
            store.run_finish(run, state, None);
        }
        let (attempts, last) = store.run_failures("group/service", "42", "abc");
        assert_eq!(attempts, 2);
        let counts = store.failure_counts();
        assert_eq!(counts.len(), 1, "model_down не сеется");
        assert_eq!(
            counts[0],
            ("group/service".into(), "42".into(), "abc".into(), attempts, last),
            "пара, счётчик и время последней неудачи"
        );
        assert!(counts[0].4 > 0);
    }


    /// `agr:review-publish`: лимит заметок в час читается из журнала.
    #[test]
    fn counts_posted_notes_in_the_last_hour() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("s.sqlite3")).unwrap();
        assert_eq!(store.notes_last_hour(), 0);
        store.log(LogEntry {
            kind: "note_posted",
            role: "reviewer",
            run: Some(1),
            data: json!({}),
        });
        assert_eq!(store.notes_last_hour(), 1);
    }

    /// `agr:direct-answer`: лимит считает только ответы по префильтру; триггеры
    /// и прочие записи не расходуют его.
    #[test]
    fn counts_prefilter_answers_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("s.sqlite3")).unwrap();
        store.log(LogEntry {
            kind: "answer_started",
            role: "reviewer",
            run: None,
            data: json!({"source": "trigger"}),
        });
        assert_eq!(store.prefilter_answers_last_hour(), 0);
        store.log(LogEntry {
            kind: "answer_started",
            role: "reviewer",
            run: None,
            data: json!({"source": "prefilter"}),
        });
        store.log(LogEntry {
            kind: "answer_started",
            role: "reviewer",
            run: None,
            data: json!({"source": "prefilter"}),
        });
        assert_eq!(store.prefilter_answers_last_hour(), 2);
        assert_eq!(store.recent_log(1)[0].0, "answer_started");
    }
}
