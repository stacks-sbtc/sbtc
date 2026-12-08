-- Looked up by request ID, but the primary keys start with the txid.
CREATE INDEX ix_bitcoin_withdrawals_outputs_request
    ON sbtc_signer.bitcoin_withdrawals_outputs (request_id, stacks_block_hash);
CREATE INDEX ix_bitcoin_withdrawal_tx_outputs_request_id
    ON sbtc_signer.bitcoin_withdrawal_tx_outputs (request_id);

-- The request decider reads this signer's recent votes every block.
CREATE INDEX ix_deposit_signers_signer_pub_key_created_at
    ON sbtc_signer.deposit_signers (signer_pub_key, created_at);
CREATE INDEX ix_withdrawal_signers_signer_pub_key_created_at
    ON sbtc_signer.withdrawal_signers (signer_pub_key, created_at);

-- is_withdrawal_inflight walks proposed sweeps by the outputs they spend.
CREATE INDEX ix_bitcoin_tx_sighashes_prevout_txid
    ON sbtc_signer.bitcoin_tx_sighashes (prevout_txid);
