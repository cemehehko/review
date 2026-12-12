//! Что бот делает прямо сейчас и как это прервать.
//!
//! Реестр в памяти: строки `runs.state='running'` после падения процесса бывают
//! брошенными и «сейчас» не доказывают. Задачу регистрирует тот, кто её
//! исполняет (ревью, реплика в треде, сверка проекта); [`Task::run`] ведёт её до
//! конца или до прерывания, при котором future отбрасывается — вместе с идущим
//! запросом к модели. С начала публикации прервать нельзя: иначе в MR осталась
//! бы половина заметок без памяти ревью.
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio_util::sync::CancellationToken;

tokio::task_local! {
    static TASK: Arc<Task>;
}

#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Review,
    Reply,
    Scan,
}

pub struct Task {
    pub id: u64,
    pub kind: Kind,
    pub project: String,
    pub iid: String,
    pub started: i64,
    cancel: CancellationToken,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    runs: Vec<i64>,
    phase: &'static str,
    sealed: bool,
    aborted: bool,
}

/// Снимок задачи для показа.
#[derive(Debug, Clone)]
pub struct Progress {
    pub runs: Vec<i64>,
    pub phase: &'static str,
    pub can_abort: bool,
}

#[derive(Debug, PartialEq)]
pub enum Refused {
    /// Прогона ещё нет или это сверка проекта: прерывать нечего.
    NothingToAbort,
    /// Итог уже публикуется.
    Publishing,
    /// Отметку о прерывании записать не удалось.
    Failed(String),
}

impl Task {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn progress(&self) -> Progress {
        let state = self.state();
        Progress {
            runs: state.runs.clone(),
            phase: state.phase,
            can_abort: self.kind != Kind::Scan
                && !state.runs.is_empty()
                && !state.sealed
                && !state.aborted,
        }
    }

    pub(crate) fn add_run(&self, run: i64) {
        self.state().runs.push(run);
    }

    pub(crate) fn set_phase(&self, phase: &'static str) {
        self.state().phase = phase;
    }

    pub(crate) fn aborted(&self) -> bool {
        self.state().aborted
    }

    /// Начало публикации. `false` — задачу уже прервали, публиковать нельзя.
    pub(crate) fn seal(&self) -> bool {
        let mut state = self.state();
        state.sealed |= !state.aborted;
        state.sealed && !state.aborted
    }

    /// Прервать. `record` получает прогоны задачи и выполняется до отмены:
    /// после падения процесса прерванное не должно начаться заново.
    pub fn abort(
        &self,
        record: impl FnOnce(&[i64]) -> Result<(), String>,
    ) -> Result<(), Refused> {
        let mut state = self.state();
        if state.sealed {
            return Err(Refused::Publishing);
        }
        if self.kind == Kind::Scan || state.runs.is_empty() || state.aborted {
            return Err(Refused::NothingToAbort);
        }
        record(&state.runs).map_err(Refused::Failed)?;
        state.aborted = true;
        self.cancel.cancel();
        Ok(())
    }

    /// Вести работу до конца или прерывания; `None` — прервана.
    pub async fn run<F: Future>(self: &Arc<Self>, work: F) -> Option<F::Output> {
        TASK.scope(self.clone(), async {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => None,
                output = work => Some(output),
            }
        })
        .await
    }
}

/// Задача, внутри которой идёт вызов; вне `watch` (CLI) её нет.
pub(crate) fn current() -> Option<Arc<Task>> {
    TASK.try_with(Arc::clone).ok()
}

#[derive(Default)]
pub struct Activity {
    next: AtomicU64,
    tasks: Mutex<BTreeMap<u64, Arc<Task>>>,
}

impl Activity {
    fn tasks(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, Arc<Task>>> {
        self.tasks.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Задача видна, пока жив возвращённый [`Running`].
    pub fn start(&self, kind: Kind, project: &str, iid: &str) -> Running<'_> {
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let task = Arc::new(Task {
            id,
            kind,
            project: project.into(),
            iid: iid.into(),
            started: crate::store::now(),
            cancel: CancellationToken::new(),
            state: Mutex::new(State {
                phase: "отбор",
                ..State::default()
            }),
        });
        self.tasks().insert(id, task.clone());
        Running {
            activity: self,
            task,
        }
    }

    pub fn get(&self, id: u64) -> Option<Arc<Task>> {
        self.tasks().get(&id).cloned()
    }

    pub fn list(&self) -> Vec<Arc<Task>> {
        self.tasks().values().cloned().collect()
    }
}

pub struct Running<'a> {
    activity: &'a Activity,
    task: Arc<Task>,
}

impl std::ops::Deref for Running<'_> {
    type Target = Arc<Task>;
    fn deref(&self) -> &Arc<Task> {
        &self.task
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.activity.tasks().remove(&self.task.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn aborting_drops_the_work_and_publishing_refuses_to_be_aborted() {
        let activity = Activity::default();
        let task = activity.start(Kind::Review, "g/p", "1");
        assert_eq!(task.abort(|_| Ok(())), Err(Refused::NothingToAbort));
        task.add_run(7);
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        struct Flag(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Flag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let flag = Flag(dropped.clone());
        let other = task.clone();
        let (done, ()) = tokio::join!(
            task.run(async move {
                let _flag = flag;
                std::future::pending::<()>().await
            }),
            async {
                tokio::task::yield_now().await;
                other
                    .abort(|runs| {
                        assert_eq!(runs, [7]);
                        Ok(())
                    })
                    .unwrap();
            }
        );
        assert!(done.is_none() && dropped.load(Ordering::SeqCst));
        assert!(!task.seal(), "прерванная задача не публикует");

        let publishing = activity.start(Kind::Review, "g/p", "2");
        publishing.add_run(8);
        assert!(publishing.seal());
        assert_eq!(publishing.abort(|_| Ok(())), Err(Refused::Publishing));
        assert!(!publishing.progress().can_abort);
        drop(publishing);
        drop(task);
        assert!(activity.list().is_empty());
    }
}
