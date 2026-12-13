use sub_hub_conversion::{
    RenderedConfig, UniqueFlightBodies, UniqueFlightDrive, UniqueFlightFetch,
    UniqueFlightFillFailure, UniqueFlightHostFailure, UniqueFlightSessionV1,
};
use url::Url;

use crate::{
    RemoteAdapter,
    broker::{BrokerSession, RemoteResource, UniqueFetchBatch},
    userinfo::{SubscriptionUserInfoV1, parse_subscription_user_info},
};

pub(crate) async fn run<A>(
    broker: &BrokerSession<'_, A>,
    sources: &[String],
    occurrence_urls: &[Option<Url>],
    append_info: bool,
    expand: bool,
    config_url: Option<Url>,
    target: sub_hub_conversion::OutputTarget,
) -> Result<(RenderedConfig, Option<SubscriptionUserInfoV1>), UniqueFlightFillFailure>
where
    A: RemoteAdapter,
{
    let budget = broker.budget;
    let mut drive = UniqueFlightSessionV1::start(
        sources,
        occurrence_urls.iter().map(Option::as_ref),
        config_url.as_ref(),
        target,
        budget.total_decoded_bytes,
        budget.unique_remote_resources,
        append_info,
        expand,
    );
    let mut eligible_metadata = None;

    loop {
        match drive {
            UniqueFlightDrive::Ended(Ok(document)) => {
                return Ok((document, eligible_metadata));
            }
            UniqueFlightDrive::Ended(Err(failure)) => return Err(failure),
            UniqueFlightDrive::Fetch(fetch) => {
                drive = complete_fetch(broker, fetch, &mut eligible_metadata).await;
            }
        }
    }
}

async fn complete_fetch<A: RemoteAdapter>(
    broker: &BrokerSession<'_, A>,
    fetch: UniqueFlightFetch,
    eligible_metadata: &mut Option<SubscriptionUserInfoV1>,
) -> UniqueFlightDrive {
    let plan = fetch.plan(broker.active_resource_limit());
    if let Err(host) = broker.preflight_attempts(plan.leftover_count) {
        return finish_fetch(
            fetch,
            UniqueFlightBodies::Failed {
                loaded: Vec::new(),
                host,
            },
            broker,
        );
    }
    let resources = remote_resources(&plan);
    let capture = plan.capture_subscription_user_info;
    let remaining_decoded_bytes = plan.remaining_decoded_bytes;
    let charge = if plan.max_body_bytes == sub_hub_conversion::MAX_SUBSCRIPTION_INPUT_BYTES {
        sub_hub_conversion::subscription_decoded_len
    } else {
        raw_body_charge
    };

    match broker
        .load_remote_resources(&resources, remaining_decoded_bytes, charge)
        .await
    {
        UniqueFetchBatch::Complete(responses) => {
            if capture {
                *eligible_metadata = responses.first().and_then(|response| {
                    parse_subscription_user_info(response.subscription_user_info.clone())
                });
            }
            let bodies = responses
                .into_iter()
                .map(|response| response.body)
                .collect::<Vec<_>>();
            finish_fetch(fetch, UniqueFlightBodies::Complete(bodies), broker)
        }
        UniqueFetchBatch::Failed { loaded, host } => {
            finish_fetch(fetch, UniqueFlightBodies::Failed { loaded, host }, broker)
        }
        UniqueFetchBatch::OverDecodedBudget { loaded } => finish_fetch(
            fetch,
            UniqueFlightBodies::OverDecodedBudget { loaded },
            broker,
        ),
        UniqueFetchBatch::Misaligned => {
            drop(fetch);
            UniqueFlightDrive::Ended(Err(UniqueFlightFillFailure::Internal))
        }
    }
}

fn finish_fetch<A: RemoteAdapter>(
    fetch: UniqueFlightFetch,
    bodies: UniqueFlightBodies,
    broker: &BrokerSession<'_, A>,
) -> UniqueFlightDrive {
    fetch.fulfill(bodies, accept_outbound(broker))
}

fn raw_body_charge(body: &[u8]) -> usize {
    body.len()
}

fn remote_resources(plan: &sub_hub_conversion::UniqueFlightFetchPlan<'_>) -> Vec<RemoteResource> {
    plan.urls()
        .map(|url| RemoteResource {
            url: url.clone(),
            max_body_bytes: plan.max_body_bytes,
            capture_subscription_user_info: plan.capture_subscription_user_info,
        })
        .collect()
}

fn accept_outbound<'b, A: RemoteAdapter>(
    broker: &'b BrokerSession<'_, A>,
) -> impl FnMut(&str) -> Result<Url, UniqueFlightHostFailure> + 'b {
    |url| {
        broker
            .accept_outbound(url)
            .map_err(|_| UniqueFlightHostFailure::Rejected)
    }
}
