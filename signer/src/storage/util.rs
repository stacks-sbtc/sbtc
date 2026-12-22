//! General utilities for the storage.

use std::collections::BTreeMap;
use std::collections::HashSet;

use crate::bitcoin::utxo::SignerUtxo;
use crate::error::Error;
use crate::storage::model;

/// Given the sBTC transactions in a block, return the signer UTXO locked by
/// one of the known signer key sets, if there is exactly one.
pub fn get_utxo(
    key_sets: &BTreeMap<bitcoin::ScriptBuf, &model::SignerKeySet>,
    sbtc_txs: Vec<bitcoin::Transaction>,
) -> Result<Option<SignerUtxo>, Error> {
    let spent: HashSet<bitcoin::OutPoint> = sbtc_txs
        .iter()
        .flat_map(|tx| tx.input.iter().map(|txin| txin.previous_output))
        .collect();

    let mut utxos = sbtc_txs
        .iter()
        .flat_map(|tx| {
            if let Some(tx_out) = tx.output.first() {
                let outpoint = bitcoin::OutPoint::new(tx.compute_txid(), 0);
                if let Some(key_set) = key_sets.get(&tx_out.script_pubkey)
                    && !spent.contains(&outpoint)
                {
                    return Some(new_signer_utxo(outpoint, tx_out.value.to_sat(), key_set));
                }
            }

            None
        })
        .collect::<Vec<_>>();

    match utxos.len() {
        0 => Ok(None),
        1 => utxos.pop().transpose(),
        _ => Err(Error::TooManySignerUtxos),
    }
}

/// Create the signers' UTXO from its outpoint, its amount in sats, and the
/// stored key set that locks it.
///
/// This returns an error if a v1 key set locks the UTXO, since the signers
/// can no longer spend it.
pub fn new_signer_utxo(
    outpoint: bitcoin::OutPoint,
    amount: u64,
    key_set: &model::SignerKeySet,
) -> Result<SignerUtxo, Error> {
    if key_set.version == model::KeySetVersion::V1 {
        return Err(Error::V1SignerUtxoNotSupported(outpoint));
    }

    // The database has the derived public keys of v2 key sets, so we build
    // the key set from them as they are, whatever our current rules for new
    // key sets are.
    let public_keys = key_set.public_keys.iter().map(Into::into);
    Ok(SignerUtxo {
        outpoint,
        amount,
        key_set: sbtc::SignerKeySet::new_unchecked(public_keys, key_set.signatures_required),
    })
}
