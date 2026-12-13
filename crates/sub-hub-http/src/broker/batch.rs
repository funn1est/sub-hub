use futures::{StreamExt, stream::FuturesUnordered};
use sub_hub_conversion::UniqueFlightHostFailure;

use super::{BrokerSession, RemoteAdapter, RemoteResource, UniqueFetchBatch};

impl<A: RemoteAdapter> BrokerSession<'_, A> {
    pub(crate) async fn load_remote_resources(
        &self,
        resources: &[RemoteResource],
        remaining_decoded_bytes: usize,
        charge: fn(&[u8]) -> usize,
    ) -> UniqueFetchBatch {
        let maximum_batch_attempts = resources
            .len()
            .checked_mul(self.budget.attempts_per_resource);
        let has_full_attempt_budget = maximum_batch_attempts.is_some_and(|maximum| {
            self.attempts
                .load(std::sync::atomic::Ordering::Relaxed)
                .checked_add(maximum)
                .is_some_and(|total| total <= self.budget.session_attempts)
        });
        let active_cap = if has_full_attempt_budget {
            self.budget.active_resources
        } else {
            1
        };
        let mut next_index = 0;
        let mut active_indices = vec![false; resources.len()];
        let mut active = FuturesUnordered::new();
        let mut loaded = (0..resources.len()).map(|_| None).collect::<Vec<_>>();
        let mut charged = vec![None; resources.len()];
        let mut selected_failure: Option<(usize, BatchStop)> = None;

        loop {
            while selected_failure.is_none()
                && next_index < resources.len()
                && active.len() < active_cap
            {
                let now = match self.now_millis() {
                    Ok(now) => now,
                    Err(error) => {
                        prefer_earlier(&mut selected_failure, next_index, BatchStop::Host(error));
                        break;
                    }
                };
                if now >= self.total_deadline_millis {
                    prefer_earlier(
                        &mut selected_failure,
                        next_index,
                        BatchStop::Host(UniqueFlightHostFailure::Timeout),
                    );
                    break;
                }
                let resource_deadline = now
                    .saturating_add(self.budget.fetch_deadline_millis)
                    .min(self.total_deadline_millis);
                let index = next_index;
                active_indices[index] = true;
                active.push(self.load_indexed_remote(
                    index,
                    resources[index].clone(),
                    resource_deadline,
                ));
                next_index += 1;
            }

            let must_settle_earlier = selected_failure.as_ref().is_some_and(|(failed_index, _)| {
                active_indices
                    .iter()
                    .take(*failed_index)
                    .any(|is_active| *is_active)
            });
            if active.is_empty() || (selected_failure.is_some() && !must_settle_earlier) {
                break;
            }

            let Some((index, result)) = active.next().await else {
                break;
            };
            active_indices[index] = false;
            match result {
                Ok(response) => record_loaded_body(
                    index,
                    response,
                    &mut loaded,
                    &mut charged,
                    remaining_decoded_bytes,
                    charge,
                    &mut selected_failure,
                ),
                Err(error) => {
                    prefer_earlier(&mut selected_failure, index, BatchStop::Host(error));
                }
            }
        }

        settle_batch(loaded, resources.len(), selected_failure.as_ref())
    }

    async fn load_indexed_remote(
        &self,
        index: usize,
        resource: RemoteResource,
        deadline_millis: u64,
    ) -> (
        usize,
        Result<super::RemoteResponse, UniqueFlightHostFailure>,
    ) {
        let result = self.load_remote(resource, deadline_millis).await;
        (index, result)
    }
}

#[derive(Clone, Copy)]
enum BatchStop {
    Host(UniqueFlightHostFailure),
    Budget,
}

fn prefer_earlier(selected: &mut Option<(usize, BatchStop)>, index: usize, stop: BatchStop) {
    if selected.as_ref().is_none_or(|(failed, _)| index < *failed) {
        *selected = Some((index, stop));
    }
}

fn record_loaded_body(
    index: usize,
    response: super::RemoteResponse,
    loaded: &mut [Option<super::RemoteResponse>],
    charged: &mut [Option<usize>],
    remaining_decoded_bytes: usize,
    charge: fn(&[u8]) -> usize,
    selected_failure: &mut Option<(usize, BatchStop)>,
) {
    let past_budget = matches!(
        *selected_failure,
        Some((failed, BatchStop::Budget)) if index > failed
    );
    if past_budget {
        return;
    }
    charged[index] = Some(charge(&response.body));
    loaded[index] = Some(response);
    let Some(crossing) = prefix_over_budget(charged, remaining_decoded_bytes) else {
        return;
    };
    prefer_earlier(selected_failure, crossing, BatchStop::Budget);
    for slot in loaded.iter_mut().skip(crossing + 1) {
        *slot = None;
    }
    for slot in charged.iter_mut().skip(crossing + 1) {
        *slot = None;
    }
}

fn settle_batch(
    loaded: Vec<Option<super::RemoteResponse>>,
    resource_count: usize,
    selected_failure: Option<&(usize, BatchStop)>,
) -> UniqueFetchBatch {
    match selected_failure.copied() {
        Some((index, BatchStop::Host(error))) => match dense_bodies_prefix(loaded, index) {
            Some(prefix) => UniqueFetchBatch::Failed {
                loaded: prefix,
                host: error,
            },
            None => UniqueFetchBatch::Misaligned,
        },
        Some((index, BatchStop::Budget)) => {
            let end = index + 1;
            if end == resource_count {
                loaded
                    .into_iter()
                    .collect::<Option<Vec<_>>>()
                    .map_or(UniqueFetchBatch::Misaligned, UniqueFetchBatch::Complete)
            } else {
                match dense_bodies_prefix(loaded, end) {
                    Some(prefix) => UniqueFetchBatch::OverDecodedBudget { loaded: prefix },
                    None => UniqueFetchBatch::Misaligned,
                }
            }
        }
        None => loaded
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .map_or(UniqueFetchBatch::Misaligned, UniqueFetchBatch::Complete),
    }
}

fn prefix_over_budget(charged: &[Option<usize>], remaining: usize) -> Option<usize> {
    let mut sum = 0usize;
    for (index, charge) in charged.iter().enumerate() {
        let charge = (*charge)?;
        match sum.checked_add(charge) {
            Some(next) if next <= remaining => sum = next,
            Some(_) | None => return Some(index),
        }
    }
    None
}

fn dense_bodies_prefix(
    loaded: Vec<Option<super::RemoteResponse>>,
    end: usize,
) -> Option<Vec<Vec<u8>>> {
    loaded
        .into_iter()
        .take(end)
        .map(|slot| slot.map(|response| response.body))
        .collect()
}

#[cfg(test)]
mod dense_prefix_tests {
    use http::StatusCode;

    use super::dense_bodies_prefix;
    use crate::broker::RemoteResponse;

    fn slot(body: &[u8]) -> RemoteResponse {
        RemoteResponse::body(StatusCode::OK, body.to_vec())
    }

    #[test]
    fn dense_prefix_collects_bodies_before_the_failed_index() {
        let loaded = vec![Some(slot(b"a")), Some(slot(b"b")), None];
        assert_eq!(
            dense_bodies_prefix(loaded, 2),
            Some(vec![b"a".to_vec(), b"b".to_vec()])
        );
    }

    #[test]
    fn hole_before_failed_index_is_misaligned() {
        let loaded = vec![Some(slot(b"a")), None, Some(slot(b"c"))];
        assert_eq!(dense_bodies_prefix(loaded, 2), None);
    }
}
