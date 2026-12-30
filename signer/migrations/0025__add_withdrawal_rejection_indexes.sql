-- Indexes for deciding whether a withdrawal request may be rejected.

-- The signer looks up the approvals of each confirmed sweep by its txid.
CREATE INDEX ix_bitcoin_tx_sighashes_txid ON sbtc_signer.bitcoin_tx_sighashes(txid);

-- The signer looks up the chain tips under which it approved sweeps
-- servicing the request.
CREATE INDEX ix_bitcoin_withdrawals_outputs_request_id ON sbtc_signer.bitcoin_withdrawals_outputs(request_id, stacks_block_hash);
