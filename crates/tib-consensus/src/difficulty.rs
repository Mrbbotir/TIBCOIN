use crate::params::ConsensusParams;
use tib_primitives::{BlockHeader, ConsensusProof, U256};

/// Computes the next block target using **LWMA (Linearly Weighted Moving Average)**,
/// giving recent blocks higher weight to respond smoothly to hashrate swings while
/// clamping solve times to resist timestamp manipulation.
///
/// `recent_headers` must be ordered from oldest to newest and end at the parent block.
pub fn next_target_lwma(params: &ConsensusParams, recent_headers: &[BlockHeader]) -> U256 {
    next_target_lwma_for_proof(params, recent_headers, None)
}

/// Computes an independent LWMA target for one proof mode.
///
/// `proof_kind` filters history so NativePoW and QtcAuxPow maintain separate
/// difficulty schedules rather than sharing one target.
pub fn next_target_lwma_for_proof(
    params: &ConsensusParams,
    recent_headers: &[BlockHeader],
    proof_kind: Option<bool>,
) -> U256 {
    let filtered: Vec<&BlockHeader> = match proof_kind {
        Some(auxpow) => recent_headers
            .iter()
            .filter(|header| {
                matches!(header.consensus_proof, ConsensusProof::QtcAuxPow(_)) == auxpow
            })
            .collect(),
        None => recent_headers.iter().collect(),
    };

    let recent_headers: Vec<BlockHeader> = filtered.into_iter().cloned().collect();
    let n = params.lwma_window;
    if recent_headers.len() <= n {
        return params.max_target;
    }

    let window = &recent_headers[recent_headers.len() - (n + 1)..];
    let t = params.target_block_time_secs as i64;

    let mut weighted_solvetimes: u128 = 0;
    let mut sum_target_div = U256::ZERO;
    let k: u128 = (n as u128) * ((n as u128) + 1) * (t as u128) / 2;

    for i in 1..=n {
        let mut solvetime = window[i].timestamp as i64 - window[i - 1].timestamp as i64;
        // Clamp solve time to [1, 6*T] to prevent timestamp attacks and stalls.
        if solvetime < 1 {
            solvetime = 1;
        }
        if solvetime > 6 * t {
            solvetime = 6 * t;
        }
        weighted_solvetimes += (solvetime as u128) * (i as u128);

        // Accumulate target / (n * k_scale) cleanly using U256 division first to avoid overflow.
        let scaled = window[i].target.div_u64(n as u64);
        sum_target_div = sum_target_div.saturating_add(scaled);
    }

    // Prevent extreme single-step swings: clamp ratio to [0.5x, 2.0x] of average target.
    let min_weighted = k / 2;
    let max_weighted = k * 2;
    let clamped = weighted_solvetimes.clamp(min_weighted.max(1), max_weighted.max(1));

    // next_target = avg_target * clamped / k
    // Divide by k first when clamped is large, or scale via u64 safely.
    let k_u64 = k.min(u64::MAX as u128) as u64;
    let clamped_u64 = clamped.min(u64::MAX as u128) as u64;

    let next = sum_target_div
        .div_u64(k_u64)
        .saturating_mul_u64(clamped_u64);
    if next.is_zero() {
        U256::ONE
    } else if next > params.max_target {
        params.max_target
    } else {
        next
    }
}

/// Computes Median Time Past (MTP) of up to the last 11 block headers.
pub fn median_time_past(recent_headers: &[BlockHeader]) -> u64 {
    if recent_headers.is_empty() {
        return 0;
    }
    let slice = if recent_headers.len() > 11 {
        &recent_headers[recent_headers.len() - 11..]
    } else {
        recent_headers
    };
    let mut times: Vec<u64> = slice.iter().map(|h| h.timestamp).collect();
    times.sort_unstable();
    times[times.len() / 2]
}

#[cfg(test)]
mod tests {
    use super::*;
    use tib_primitives::{Nonce64, QtcAuxPowProof};

    fn header(height: u64, timestamp: u64, target: U256, proof_kind: bool) -> BlockHeader {
        let proof = if proof_kind {
            ConsensusProof::QtcAuxPow(QtcAuxPowProof {
                qtc_pre_header_bytes: vec![],
                qtc_extrinsics_root: tib_crypto::Hash256::ZERO,
                qtc_nonce: Nonce64::ZERO,
                qtc_commitment_extrinsic: vec![],
                qtc_extrinsic_trie_proof: vec![],
                qtc_extrinsic_index: 0,
                aux_merkle_branch: vec![],
                aux_merkle_size: 1,
                aux_merkle_nonce: 0,
            })
        } else {
            ConsensusProof::NativePow {
                nonce: Nonce64::ZERO,
            }
        };
        BlockHeader {
            version: 1,
            chain_id: 1,
            height,
            parent_hash: tib_crypto::Hash256::ZERO,
            tx_merkle_root: tib_crypto::Hash256::ZERO,
            state_root: tib_crypto::Hash256::ZERO,
            timestamp,
            target,
            consensus_proof: proof,
        }
    }

    #[test]
    fn tracks_native_and_auxpow_targets_independently() {
        let params = ConsensusParams::for_network(tib_primitives::Network::Regtest);
        let start_target = U256::target_with_leading_zero_bits(12);
        let mut headers = Vec::new();
        for i in 0..=params.lwma_window as u64 {
            headers.push(header(i, 1_700_000_000 + i, start_target, false));
            headers.push(header(i, 1_700_000_000 + i * 6, start_target, true));
        }

        let native = next_target_lwma_for_proof(&params, &headers, Some(false));
        let auxpow = next_target_lwma_for_proof(&params, &headers, Some(true));

        assert!(native < start_target);
        assert!(auxpow > start_target);
    }
}
