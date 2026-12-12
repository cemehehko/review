//! Сохраняемая очередь ревью (`agr:review-attention`, `agr:event-idempotent`).
//! Пустой iid — сверка проекта после push; иначе — перечитать MR перед ревью.
//! Поколение защищает новый пуш во время работы от удаления старым исполнителем.
//! Один процесс владеет БД; после рестарта незавершённое снова доступно.
use crate::store::{now, Store};
use rusqlite::{params, OptionalExtension};

/// Сколько хранится отметка о доставленном событии: GitLab повторяет доставку
/// в пределах часов, неделя — с запасом; старше — удаляется.
const EVENT_TTL_SECONDS: i64 = 7 * 24 * 3600;

#[derive(Debug)]
pub struct Job {
    pub project: String,
    pub iid: String,
    pub generation: i64,
    /// Поставлено человеком из веб-интерфейса: смотреть, минуя отбор.
    pub manual: bool,
}

/// Строка очереди для веб-интерфейса.
#[derive(Debug, serde::Serialize)]
pub struct Queued {
    pub project: String,
    pub iid: String,
    pub active: bool,
    /// Не брать раньше этого времени (повтор после неудачи); 0 — можно сразу.
    pub ready: i64,
    pub manual: bool,
    /// Последнее изменение MR по данным GitLab; пусто, пока его не прочитали.
    pub updated: Option<String>,
}

impl Store {
    /// Полный снимок членства и новые проекты в очереди — одна транзакция.
    pub fn save_project_snapshot(
        &self,
        key: &str,
        projects: &[String],
        added: &[String],
    ) -> Result<(), String> {
        let mut conn = self.connection.lock().expect("store mutex");
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO meta(key,value) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, serde_json::to_string(projects).map_err(|e|e.to_string())?]).map_err(|e|e.to_string())?;
        for project in added {
            tx.execute("INSERT INTO review_queue(project,iid,generation) VALUES (?1,'',1) ON CONFLICT(project,iid) DO UPDATE SET generation=generation+1,ready=0",[project]).map_err(|e|e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())
    }

    /// Событие и работа фиксируются атомарно; повторная доставка — без новой работы.
    pub fn enqueue_review(
        &self,
        project: &str,
        iid: &str,
        event: Option<&str>,
    ) -> Result<bool, String> {
        let mut conn = self.connection.lock().expect("store mutex");
        if event.is_some() {
            // Вне транзакции: дубль откатывает её, а чистка должна остаться.
            conn.execute(
                "DELETE FROM webhook_events WHERE ts < ?1",
                params![now() - EVENT_TTL_SECONDS],
            )
            .map_err(|e| e.to_string())?;
        }
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        if let Some(id) = event {
            if tx
                .execute(
                    "INSERT OR IGNORE INTO webhook_events VALUES (?1, ?2)",
                    params![id, now()],
                )
                .map_err(|e| e.to_string())?
                == 0
            {
                return Ok(false);
            }
        }
        tx.execute(
            "INSERT INTO review_queue(project,iid,generation) VALUES (?1,?2,1)
                    ON CONFLICT(project,iid) DO UPDATE SET generation=generation+1,ready=0",
            params![project, iid],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// Сверка по таймеру: поставить задание, только если его нет. Поколение и
    /// пауза существующего (идущее ревью, отложенный повтор) не трогаются —
    /// в отличие от события, которое поднимает поколение.
    pub fn ensure_review(&self, project: &str, iid: &str) -> Result<(), String> {
        self.connection
            .lock()
            .expect("store mutex")
            .execute(
                "INSERT INTO review_queue(project,iid,generation) VALUES (?1,?2,1)
                    ON CONFLICT(project,iid) DO NOTHING",
                params![project, iid],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn set_queue_updated(&self, project: &str, iid: &str, updated: &str) -> Result<(), String> {
        self.connection
            .lock()
            .expect("store mutex")
            .execute(
                "UPDATE review_queue SET updated=?3 WHERE project=?1 AND iid=?2",
                [project, iid, updated],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Убрать ждущее задание, не прошедшее отбор. Идущее и поставленное
    /// человеком остаются; отметки «снят» нет — новый коммит вернёт MR.
    pub fn drop_review(&self, project: &str, iid: &str) -> Result<(), String> {
        self.connection
            .lock()
            .expect("store mutex")
            .execute(
                "DELETE FROM review_queue WHERE project=?1 AND iid=?2 AND active=0 AND manual=0",
                [project, iid],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn recover_review_queue(&self) -> Result<(), String> {
        self.connection
            .lock()
            .expect("store mutex")
            .execute("UPDATE review_queue SET active=0", [])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Захват одного проекта или MR, без двух исполнителей одного ключа.
    pub fn claim_review(&self, projects: bool) -> Result<Option<Job>, String> {
        let mut conn = self.connection.lock().expect("store mutex");
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let job = tx
            .query_row(
                "SELECT project,iid,generation,manual FROM review_queue
            WHERE active=0 AND ready<=?1 AND (iid='')=?2 ORDER BY priority DESC,ready,rowid LIMIT 1",
                params![now(), projects],
                |r| {
                    Ok(Job {
                        project: r.get(0)?,
                        iid: r.get(1)?,
                        generation: r.get(2)?,
                        manual: r.get::<_, i64>(3)? > 0,
                    })
                },
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some(job) = &job {
            tx.execute(
                "UPDATE review_queue SET active=1 WHERE project=?1 AND iid=?2",
                params![job.project, job.iid],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(job)
    }

    /// Удалить завершённое поколение; новый пуш сохраняется. Ошибка — повтор позже.
    pub fn finish_review_job(&self, job: &Job, retry_at: Option<i64>) -> Result<(), String> {
        let mut conn = self.connection.lock().expect("store mutex");
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        if retry_at.is_none() {
            tx.execute(
                "DELETE FROM review_queue WHERE project=?1 AND iid=?2 AND generation=?3",
                params![job.project, job.iid, job.generation],
            )
            .map_err(|e| e.to_string())?;
        }
        if retry_at.is_none() {
            // Строка пережила удаление — пришла новая работа. Исполненный ручной
            // запрос и подъём в очереди на неё не переносятся.
            tx.execute(
                "UPDATE review_queue SET priority=0, manual=CASE WHEN manual<=?3 THEN 0 ELSE manual END
                    WHERE project=?1 AND iid=?2",
                params![job.project, job.iid, job.generation],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.execute("UPDATE review_queue SET active=0, ready=CASE WHEN generation=?3 THEN ?4 ELSE 0 END WHERE project=?1 AND iid=?2", params![job.project,job.iid,job.generation,retry_at.unwrap_or(0)]).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Ручной запрос: снять отметку пропуска и поставить задание, не дожидаясь
    /// паузы повтора. `path` — путь MR, `project` — как он назван в зоне.
    pub fn enqueue_manual(&self, project: &str, iid: &str, path: &str) -> Result<(), String> {
        let mut conn = self.connection.lock().expect("store mutex");
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM review_skip WHERE project=?1 AND iid=?2", [path, iid])
            .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO review_queue(project,iid,generation,manual) VALUES (?1,?2,1,1)
                ON CONFLICT(project,iid) DO UPDATE SET generation=generation+1, manual=generation+1, ready=0",
            [project, iid],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    /// Поднять задание в начало. `false` — такого MR в очереди нет.
    pub fn queue_front(&self, project: &str, iid: &str) -> Result<bool, String> {
        self.connection
            .lock()
            .expect("store mutex")
            .execute(
                "UPDATE review_queue SET ready=0,
                    priority=(SELECT COALESCE(MAX(priority),0)+1 FROM review_queue)
                    WHERE project=?1 AND iid=?2 AND iid<>''",
                [project, iid],
            )
            .map(|rows| rows == 1)
            .map_err(|e| e.to_string())
    }

    /// Убрать неактивное задание и запомнить ревизию, иначе сверка вернёт его.
    /// `false` — задания нет или его уже взял исполнитель.
    pub fn queue_remove(
        &self,
        project: &str,
        iid: &str,
        path: &str,
        head_sha: &str,
    ) -> Result<bool, String> {
        let mut conn = self.connection.lock().expect("store mutex");
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        let removed = tx
            .execute(
                "DELETE FROM review_queue WHERE project=?1 AND iid=?2 AND iid<>'' AND active=0",
                [project, iid],
            )
            .map_err(|e| e.to_string())?;
        if removed == 0 {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO review_skip(project,iid,head_sha,ts) VALUES (?1,?2,?3,?4)
                ON CONFLICT(project,iid) DO UPDATE SET head_sha=excluded.head_sha, ts=excluded.ts",
            params![path, iid, head_sha, now()],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// Задания MR в порядке захвата; сверки проектов сюда не входят.
    pub fn queued_reviews(&self) -> Result<Vec<Queued>, String> {
        let conn = self.connection.lock().expect("store mutex");
        let mut query = conn
            .prepare(
                "SELECT project,iid,active,ready,manual,updated FROM review_queue WHERE iid<>''
                    ORDER BY active DESC,priority DESC,ready,rowid",
            )
            .map_err(|e| e.to_string())?;
        let rows = query
            .query_map([], |r| {
                Ok(Queued {
                    project: r.get(0)?,
                    iid: r.get(1)?,
                    active: r.get(2)?,
                    ready: r.get(3)?,
                    manual: r.get::<_, i64>(4)? > 0,
                    updated: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| e.to_string())
    }

    pub fn review_queue_len(&self) -> Result<usize, String> {
        self.connection
            .lock()
            .expect("store mutex")
            .query_row("SELECT count(*) FROM review_queue", [], |r| r.get::<_, i64>(0))
            .map(|count| count as usize)
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// `agr:event-idempotent`, `agr:review-attention`.
    #[test]
    fn preserves_new_push_during_review_and_deduplicates_delivery() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("queue.db")).unwrap();
        assert!(store.enqueue_review("g/p", "1", Some("event-1")).unwrap());
        let job = store.claim_review(false).unwrap().unwrap();
        assert!(!store.enqueue_review("g/p", "1", Some("event-1")).unwrap());
        assert!(store.enqueue_review("g/p", "1", Some("event-2")).unwrap());
        assert!(store.claim_review(false).unwrap().is_none());
        store.finish_review_job(&job, None).unwrap();
        let next = store.claim_review(false).unwrap().unwrap();
        assert!(next.generation > job.generation);
        store.finish_review_job(&next, None).unwrap();
        assert_eq!(store.review_queue_len().unwrap(), 0);
    }
    /// `agr:review-attention`, `agr:event-idempotent`.
    #[test]
    fn recovers_claimed_work_and_event_dedup_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("queue.db");
        {
            let store = Store::open(&path).unwrap();
            store.enqueue_review("g/p", "", Some("push")).unwrap();
            store.claim_review(true).unwrap().unwrap();
        }
        let store = Store::open(&path).unwrap();
        store.recover_review_queue().unwrap();
        assert!(!store.enqueue_review("g/p", "", Some("push")).unwrap());
        assert!(store.claim_review(true).unwrap().is_some());
    }
    /// `agr:event-idempotent`: отметки доставленных событий старше срока
    /// удаляются, свежая доставка по-прежнему дубль.
    #[test]
    fn forgets_delivered_events_after_the_retention_period() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("queue.db")).unwrap();
        assert!(store.enqueue_review("g/p", "1", Some("old")).unwrap());
        assert!(store.enqueue_review("g/p", "1", Some("fresh")).unwrap());
        store
            .connection
            .lock()
            .unwrap()
            .execute(
                "UPDATE webhook_events SET ts=?1 WHERE id='old'",
                params![now() - EVENT_TTL_SECONDS - 1],
            )
            .unwrap();
        assert!(!store.enqueue_review("g/p", "1", Some("fresh")).unwrap());
        let count: i64 = store
            .connection
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM webhook_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1, "старая отметка удалена, свежая осталась");
    }
    /// `agr:review-attention`, `agr:review-retry`: сверка по таймеру не сбрасывает
    /// паузу отложенного повтора и не поднимает поколение идущего ревью.
    #[test]
    fn a_periodic_scan_leaves_an_existing_job_alone() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("queue.db")).unwrap();
        store.ensure_review("g/p", "1").unwrap();
        let job = store.claim_review(false).unwrap().unwrap();
        store.ensure_review("g/p", "1").unwrap();
        store.finish_review_job(&job, Some(now() + 3600)).unwrap();
        store.ensure_review("g/p", "1").unwrap();
        assert!(
            store.claim_review(false).unwrap().is_none(),
            "отложенный повтор не разбужен сверкой"
        );
        assert_eq!(store.review_queue_len().unwrap(), 1);
    }
    /// `agr:review-retry`, `agr:review-attention`: пауза одного MR не держит очередь.
    #[test]
    fn defers_failed_job_without_blocking_others_and_wakes_on_push() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("queue.db")).unwrap();
        store.enqueue_review("g/p", "1", None).unwrap();
        let job = store.claim_review(false).unwrap().unwrap();
        store.finish_review_job(&job, Some(now() + 3600)).unwrap();
        store.enqueue_review("g/p", "2", None).unwrap();
        let other = store.claim_review(false).unwrap().unwrap();
        assert_eq!(other.iid, "2");
        store.finish_review_job(&other, None).unwrap();
        assert!(store.claim_review(false).unwrap().is_none());
        store.enqueue_review("g/p", "1", Some("new-head")).unwrap();
        assert_eq!(store.claim_review(false).unwrap().unwrap().iid, "1");
    }
    /// `agr:review-attention`: сбой старого поколения не задерживает новый пуш.
    #[test]
    fn keeps_new_generation_ready_when_old_review_fails() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("queue.db")).unwrap();
        store.enqueue_review("g/p", "1", None).unwrap();
        let old = store.claim_review(false).unwrap().unwrap();
        store.enqueue_review("g/p", "1", Some("new-push")).unwrap();
        store.finish_review_job(&old, Some(now() + 3600)).unwrap();
        let new = store.claim_review(false).unwrap().unwrap();
        assert_eq!(new.generation, old.generation + 1);
    }

    /// `agr:review-attention`: параллельные исполнители не захватывают один MR.
    #[test]
    fn claims_each_merge_request_once_across_workers() {
        let dir = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(Store::open(&dir.path().join("queue.db")).unwrap());
        for iid in 1..=24 {
            store.enqueue_review("g/p", &iid.to_string(), None).unwrap();
        }
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let store = store.clone();
                std::thread::spawn(move || {
                    let mut claimed = vec![];
                    while let Some(job) = store.claim_review(false).unwrap() {
                        claimed.push(job.iid);
                    }
                    claimed
                })
            })
            .collect();
        let claimed: Vec<_> = workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect();
        assert_eq!(claimed.len(), 24);
        assert_eq!(
            claimed
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            24
        );
    }

    /// `agr:review-attention`: новые проекты сразу в очереди, снимок переживает рестарт.
    #[test]
    fn saves_membership_with_new_project_work_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("queue.db");
        {
            let store = Store::open(&path).unwrap();
            store
                .save_project_snapshot(
                    "members",
                    &["g/old".into(), "g/new".into()],
                    &["g/new".into()],
                )
                .unwrap();
            let job = store.claim_review(true).unwrap().unwrap();
            assert_eq!(job.project, "g/new");
            store
                .connection
                .lock()
                .unwrap()
                .execute("DROP TABLE review_queue", [])
                .unwrap();
            assert!(store
                .save_project_snapshot("members", &["g/other".into()], &["g/other".into()])
                .is_err());
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.meta_get("members").unwrap(), r#"["g/old","g/new"]"#);
    }

    #[test]
    fn a_moved_up_job_is_claimed_first_and_a_newer_manual_request_survives() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("queue.db")).unwrap();
        for iid in ["1", "2"] {
            store.ensure_review("g/p", iid).unwrap();
        }
        assert!(store.queue_front("g/p", "2").unwrap());
        assert!(!store.queue_front("g/p", "9").unwrap());
        let job = store.claim_review(false).unwrap().unwrap();
        assert!(job.iid == "2" && !job.manual);
        assert!(!store.queue_remove("g/p", "2", "g/p", "sha").unwrap(), "взятое не убрать");
        // Пока ревью идёт, человек просит посмотреть ещё раз.
        store.enqueue_manual("g/p", "2", "g/p").unwrap();
        store.finish_review_job(&job, None).unwrap();
        let rows = store.queued_reviews().unwrap();
        assert_eq!(rows[0].iid, "1", "подъём не переносится на новую работу");
        assert!(rows[1].iid == "2" && rows[1].manual);
        // Исполненный ручной запрос не делает ручным следующий пуш.
        store.claim_review(false).unwrap().unwrap();
        let manual = store.claim_review(false).unwrap().unwrap();
        assert!(manual.manual);
        store.enqueue_review("g/p", "2", None).unwrap();
        store.finish_review_job(&manual, None).unwrap();
        let rows = store.queued_reviews().unwrap();
        assert!(rows.iter().all(|row| !row.manual));
    }
}
