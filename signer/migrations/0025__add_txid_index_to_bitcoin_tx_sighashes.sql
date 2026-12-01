-- Index the sighash rows by transaction ID. When deciding whether a
-- withdrawal request may be rejected, the signer looks up the approvals of
-- each confirmed sweep by its txid.

CREATE INDEX ix_bitcoin_tx_sighashes_txid ON sbtc_signer.bitcoin_tx_sighashes(txid);
