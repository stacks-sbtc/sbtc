//! The bitcoin chain functions and the queries rewritten around them return
//! the same rows as before, for any chain tip and canonical marking.

use std::collections::BTreeSet;
use std::collections::HashMap;
use std::fmt::Debug;

use fake::Fake as _;
use fake::Faker;
use rand::Rng as _;
use rand::rngs::StdRng;
use rand::seq::SliceRandom as _;

use signer::DEPOSIT_LOCKTIME_BLOCK_BUFFER;
use signer::MAX_MEMPOOL_PACKAGE_TX_COUNT;
use signer::MAX_REORG_BLOCK_COUNT;
use signer::keys::PublicKey;
use signer::storage::DbRead as _;
use signer::storage::DbWrite as _;
use signer::storage::model;
use signer::storage::model::BitcoinBlock;
use signer::storage::model::BitcoinBlockHash;
use signer::storage::model::BitcoinBlockRef;
use signer::storage::model::StacksBlock;
use signer::storage::postgres::PgStore;
use signer::testing;
use signer::testing::get_rng;

/// The body of `bitcoin_blockchain_of` from migration 0004.
const RECURSIVE_BLOCKCHAIN_OF: &str = r#"
    WITH RECURSIVE blockchain AS (
        SELECT
            blocks.block_hash
          , blocks.parent_hash
          , blocks.block_height
          , 1 AS depth
        FROM sbtc_signer.bitcoin_blocks as blocks
        WHERE blocks.block_hash = $1

        UNION ALL

        SELECT
            parent.block_hash
          , parent.parent_hash
          , parent.block_height
          , last.depth + 1
        FROM sbtc_signer.bitcoin_blocks AS parent
        JOIN blockchain AS last
            ON parent.block_hash = last.parent_hash
        WHERE last.depth < $2
    )
    SELECT
        blocks.block_hash
      , blocks.parent_hash
      , blocks.block_height
    FROM blockchain as blocks
"#;

/// The body of `bitcoin_blockchain_until` from migration 0007.
const RECURSIVE_BLOCKCHAIN_UNTIL: &str = r#"
    WITH RECURSIVE blockchain AS (
        SELECT
            blocks.block_hash
          , blocks.parent_hash
          , blocks.block_height
        FROM sbtc_signer.bitcoin_blocks as blocks
        WHERE blocks.block_hash = $1

        UNION ALL

        SELECT
            parent.block_hash
          , parent.parent_hash
          , parent.block_height
        FROM sbtc_signer.bitcoin_blocks AS parent
        JOIN blockchain AS last
          ON parent.block_hash = last.parent_hash
        WHERE last.block_height > $2
    )
    SELECT
        blocks.block_hash
      , blocks.parent_hash
      , blocks.block_height
    FROM blockchain as blocks
"#;

type BlockRow = (Vec<u8>, Vec<u8>, i64);

/// A tree of bitcoin blocks written to the database.
struct BlockTree {
    blocks: Vec<BitcoinBlock>,
    by_hash: HashMap<BitcoinBlockHash, BitcoinBlock>,
}

impl BlockTree {
    async fn new(db: &PgStore) -> Self {
        let mut tree = Self {
            blocks: Vec::new(),
            by_hash: HashMap::new(),
        };
        let mut root = BitcoinBlock::new_genesis();
        root.block_height = 100u64.into();
        tree.write(db, root).await;
        tree
    }

    async fn write(&mut self, db: &PgStore, block: BitcoinBlock) {
        db.write_bitcoin_block(&block).await.unwrap();
        self.by_hash.insert(block.block_hash, block.clone());
        self.blocks.push(block);
    }

    /// Mostly extends the newest block, sometimes forks off an earlier one.
    async fn grow(&mut self, db: &PgStore, rng: &mut StdRng, num_blocks: usize) {
        for _ in 0..num_blocks {
            let parent = if rng.gen_ratio(1, 4) {
                self.blocks.choose(rng).unwrap()
            } else {
                self.blocks.last().unwrap()
            };
            let child = parent.new_child();
            self.write(db, child).await;
        }
    }

    fn ancestors(&self, tip: &BitcoinBlockHash) -> BTreeSet<BitcoinBlockHash> {
        let mut ancestors = BTreeSet::new();
        let mut current = self.by_hash.get(tip);
        while let Some(block) = current {
            ancestors.insert(block.block_hash);
            current = self.by_hash.get(&block.parent_hash);
        }
        ancestors
    }
}

async fn blockchain_of(
    db: &PgStore,
    sql: &str,
    tip: &BitcoinBlockHash,
    depth: i32,
) -> Vec<BlockRow> {
    let mut rows = sqlx::query_as::<_, BlockRow>(sql)
        .bind(tip)
        .bind(depth)
        .fetch_all(db.pool())
        .await
        .unwrap();
    rows.sort();
    rows
}

async fn blockchain_until(
    db: &PgStore,
    sql: &str,
    tip: &BitcoinBlockHash,
    min: i64,
) -> Vec<BlockRow> {
    let mut rows = sqlx::query_as::<_, BlockRow>(sql)
        .bind(tip)
        .bind(min)
        .fetch_all(db.pool())
        .await
        .unwrap();
    rows.sort();
    rows
}

/// Both functions against their old walks, for every tip in the tree and an
/// unknown one.
async fn assert_chain_functions_match(db: &PgStore, tree: &BlockTree) {
    let blockchain_of_sql = "SELECT * FROM sbtc_signer.bitcoin_blockchain_of($1, $2)";
    let blockchain_until_sql = "SELECT * FROM sbtc_signer.bitcoin_blockchain_until($1, $2)";

    let unknown = BitcoinBlock::new_genesis().block_hash;
    let tips = tree
        .blocks
        .iter()
        .map(|block| block.block_hash)
        .chain([unknown]);
    let max_height = tree.blocks.iter().map(|b| *b.block_height).max().unwrap() as i64;

    for tip in tips {
        let height = tree
            .by_hash
            .get(&tip)
            .map_or(100, |b| *b.block_height as i64);

        for depth in [-1, 0, 1, 2, 3, 5, 8, 1000] {
            let expected = blockchain_of(db, RECURSIVE_BLOCKCHAIN_OF, &tip, depth).await;
            let actual = blockchain_of(db, blockchain_of_sql, &tip, depth).await;
            assert_eq!(actual, expected, "bitcoin_blockchain_of({tip}, {depth})");
        }

        let min_heights = [
            -1,
            99,
            100,
            101,
            height - 3,
            height - 1,
            height,
            height + 1,
            max_height + 5,
        ];
        for min in min_heights {
            let expected = blockchain_until(db, RECURSIVE_BLOCKCHAIN_UNTIL, &tip, min).await;
            let actual = blockchain_until(db, blockchain_until_sql, &tip, min).await;
            assert_eq!(actual, expected, "bitcoin_blockchain_until({tip}, {min})");
        }
    }
}

async fn canonical_blocks(db: &PgStore) -> BTreeSet<BitcoinBlockHash> {
    sqlx::query_scalar::<_, BitcoinBlockHash>(
        "SELECT block_hash FROM sbtc_signer.bitcoin_blocks WHERE is_canonical",
    )
    .fetch_all(db.pool())
    .await
    .unwrap()
    .into_iter()
    .collect()
}

/// The functions rely on `is_canonical` marking exactly the ancestors of
/// the last processed tip. Reorg a random tree, with unmarked blocks on top.
#[tokio::test]
async fn chain_functions_match_recursive_walk_across_reorgs() {
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();

    let mut tree = BlockTree::new(&db).await;
    tree.grow(&db, &mut rng, 30).await;

    // Nothing is marked yet, so this checks the walk alone.
    assert_chain_functions_match(&db, &tree).await;

    for _ in 0..8 {
        let chain_tip = tree.blocks.choose(&mut rng).unwrap().block_hash;
        db.set_canonical_bitcoin_blockchain(&chain_tip)
            .await
            .unwrap();
        assert_eq!(canonical_blocks(&db).await, tree.ancestors(&chain_tip));

        tree.grow(&db, &mut rng, 3).await;
        assert_chain_functions_match(&db, &tree).await;
    }

    testing::storage::drop_db(db).await;
}

/// Forked bitcoin and Stacks chains with the deposits, sweeps, withdrawals
/// and votes the rewritten queries read.
struct World {
    tree: BlockTree,
    stacks_blocks: Vec<StacksBlock>,
    signers: Vec<PublicKey>,
}

impl World {
    async fn new(db: &PgStore, rng: &mut StdRng) -> Self {
        let mut tree = BlockTree::new(db).await;
        tree.grow(db, rng, 24).await;

        // Tenures extend a Stacks block anchored to the bitcoin parent, and
        // sometimes fork.
        let mut stacks_blocks: Vec<StacksBlock> = Vec::new();
        for block in tree.blocks.clone() {
            let parents: Vec<StacksBlock> = stacks_blocks
                .iter()
                .filter(|stacks_block| stacks_block.bitcoin_anchor == block.parent_hash)
                .cloned()
                .collect();
            let mut parent = parents
                .choose(rng)
                .cloned()
                .unwrap_or_else(StacksBlock::new_genesis);
            let mut tenure = Vec::new();
            for _ in 0..rng.gen_range(1..=3) {
                let mut child = parent.new_child();
                child.bitcoin_anchor = block.block_hash;
                tenure.push(child.clone());
                parent = child;
            }
            if rng.gen_ratio(1, 4) {
                let mut sibling = tenure[0].clone();
                sibling.block_hash = Faker.fake_with_rng(rng);
                tenure.push(sibling);
            }
            for stacks_block in tenure {
                db.write_stacks_block(&stacks_block).await.unwrap();
                stacks_blocks.push(stacks_block);
            }
        }

        let signers: Vec<PublicKey> = (0..3).map(|_| Faker.fake_with_rng(rng)).collect();
        let key_set =
            sbtc::SignerKeySet::derive(signers.iter().copied().map(secp256k1::PublicKey::from), 2)
                .unwrap();
        let key_set = model::SignerKeySet::from(key_set);
        db.write_signer_key_set(&key_set).await.unwrap();

        let world = Self { tree, stacks_blocks, signers };
        let deposits = world.write_deposits(db, rng).await;
        let withdrawals = world.write_withdrawals(db, rng).await;
        world
            .write_sweeps(db, rng, &key_set.script_pubkey, &deposits, &withdrawals)
            .await;

        // Vote and block timestamps would otherwise follow write order.
        for table in ["bitcoin_blocks", "deposit_signers", "withdrawal_signers"] {
            let sql = format!(
                "UPDATE sbtc_signer.{table} SET created_at = now() - random() * interval '1 hour'"
            );
            sqlx::query(&sql).execute(db.pool()).await.unwrap();
        }
        world
    }

    fn random_block(&self, rng: &mut StdRng) -> BitcoinBlock {
        self.tree.blocks.choose(rng).unwrap().clone()
    }

    fn random_stacks_block(&self, rng: &mut StdRng) -> StacksBlock {
        self.stacks_blocks.choose(rng).unwrap().clone()
    }

    /// Sometimes confirms again on another branch. A transaction can't be
    /// confirmed twice on one chain.
    async fn confirm(&self, db: &PgStore, rng: &mut StdRng, txid: model::BitcoinTxId) {
        let first = self.random_block(rng);
        let mut blocks = vec![first.block_hash];
        if rng.gen_ratio(1, 4) {
            let first_ancestors = self.tree.ancestors(&first.block_hash);
            let other_branch: Vec<BitcoinBlockHash> = self
                .tree
                .blocks
                .iter()
                .map(|block| block.block_hash)
                .filter(|hash| {
                    !first_ancestors.contains(hash)
                        && !self.tree.ancestors(hash).contains(&first.block_hash)
                })
                .collect();
            blocks.extend(other_branch.choose(rng));
        }
        for block_hash in blocks {
            let tx_ref = model::BitcoinTxRef { txid, block_hash };
            db.write_bitcoin_transaction(&tx_ref).await.unwrap();
        }
    }

    async fn write_deposits(&self, db: &PgStore, rng: &mut StdRng) -> Vec<model::DepositRequest> {
        let mut deposits = Vec::new();
        for _ in 0..12 {
            let deposit = model::DepositRequest {
                lock_time: rng.gen_range(0..40),
                ..Faker.fake_with_rng(rng)
            };
            db.write_deposit_request(&deposit).await.unwrap();
            self.confirm(db, rng, deposit.txid).await;

            for signer in &self.signers {
                if rng.gen_ratio(3, 4) {
                    let decision = model::DepositSigner {
                        txid: deposit.txid,
                        output_index: deposit.output_index,
                        signer_pub_key: *signer,
                        can_accept: rng.gen_ratio(4, 5),
                        can_sign: rng.gen_ratio(4, 5),
                    };
                    db.write_deposit_signer_decision(&decision).await.unwrap();
                }
            }
            deposits.push(deposit);
        }
        deposits
    }

    async fn write_withdrawals(
        &self,
        db: &PgStore,
        rng: &mut StdRng,
    ) -> Vec<model::WithdrawalRequest> {
        let mut withdrawals: Vec<model::WithdrawalRequest> = Vec::new();
        for _ in 0..12 {
            let stacks_block = self.random_stacks_block(rng);
            let request_id = rng.gen_range(0..8);
            let exists = withdrawals.iter().any(|request| {
                request.request_id == request_id && request.block_hash == stacks_block.block_hash
            });
            if exists {
                continue;
            }
            let anchor = &self.tree.by_hash[&stacks_block.bitcoin_anchor];
            let request = model::WithdrawalRequest {
                request_id,
                block_hash: stacks_block.block_hash,
                bitcoin_block_height: anchor.block_height + rng.gen_range(0..3u64),
                ..Faker.fake_with_rng(rng)
            };
            db.write_withdrawal_request(&request).await.unwrap();

            for signer in &self.signers {
                if rng.gen_ratio(3, 4) {
                    let decision = model::WithdrawalSigner {
                        request_id: request.request_id,
                        txid: request.txid,
                        block_hash: request.block_hash,
                        signer_pub_key: *signer,
                        is_accepted: rng.gen_ratio(4, 5),
                    };
                    db.write_withdrawal_signer_decision(&decision)
                        .await
                        .unwrap();
                }
            }

            // A proposal that never got confirmed.
            if rng.gen_ratio(1, 3) {
                let proposal = model::BitcoinWithdrawalOutput {
                    request_id: request.request_id,
                    stacks_txid: request.txid,
                    stacks_block_hash: request.block_hash,
                    bitcoin_chain_tip: self.random_block(rng).block_hash,
                    ..Faker.fake_with_rng(rng)
                };
                db.write_bitcoin_withdrawals_outputs(&[proposal])
                    .await
                    .unwrap();
            }
            withdrawals.push(request);
        }
        withdrawals
    }

    /// Chained sweeps from a donation that spend deposits and pay withdrawals.
    async fn write_sweeps(
        &self,
        db: &PgStore,
        rng: &mut StdRng,
        script_pubkey: &model::ScriptPubKey,
        deposits: &[model::DepositRequest],
        withdrawals: &[model::WithdrawalRequest],
    ) {
        let donation_txid: model::BitcoinTxId = Faker.fake_with_rng(rng);
        let root = self.tree.blocks[0].block_hash;
        let tx_ref = model::BitcoinTxRef {
            txid: donation_txid,
            block_hash: root,
        };
        db.write_bitcoin_transaction(&tx_ref).await.unwrap();
        let donation = model::TxOutput {
            txid: donation_txid,
            output_index: 0,
            script_pubkey: script_pubkey.clone(),
            amount: 1_000_000,
            output_type: model::TxOutputType::Donation,
        };
        db.write_tx_output(&donation).await.unwrap();

        let mut signer_prevout = donation_txid;
        for i in 0..8 {
            let txid: model::BitcoinTxId = Faker.fake_with_rng(rng);
            self.confirm(db, rng, txid).await;

            let signer_input = model::TxPrevout {
                txid,
                prevout_txid: signer_prevout,
                prevout_output_index: 0,
                script_pubkey: script_pubkey.clone(),
                amount: 1_000,
                prevout_type: model::TxPrevoutType::SignersInput,
            };
            db.write_tx_prevout(&signer_input).await.unwrap();
            let count = rng.gen_range(0..=2);
            let spent: Vec<_> = deposits.choose_multiple(rng, count).cloned().collect();
            for deposit in spent {
                let deposit_input = model::TxPrevout {
                    txid,
                    prevout_txid: deposit.txid,
                    prevout_output_index: deposit.output_index,
                    script_pubkey: Faker.fake_with_rng(rng),
                    amount: deposit.amount,
                    prevout_type: model::TxPrevoutType::Deposit,
                };
                db.write_tx_prevout(&deposit_input).await.unwrap();
            }

            let signer_output = model::TxOutput {
                txid,
                output_index: 0,
                script_pubkey: script_pubkey.clone(),
                amount: 2_000 + 7 * i,
                output_type: model::TxOutputType::SignersOutput,
            };
            db.write_tx_output(&signer_output).await.unwrap();

            let count = rng.gen_range(0..=2);
            let paid: Vec<_> = withdrawals.choose_multiple(rng, count).cloned().collect();
            for (output_index, request) in (1..).zip(paid) {
                let withdrawal_output = model::TxOutput {
                    txid,
                    output_index,
                    script_pubkey: request.recipient.clone(),
                    amount: request.amount,
                    output_type: model::TxOutputType::Withdrawal,
                };
                db.write_tx_output(&withdrawal_output).await.unwrap();
                let withdrawal_tx_output = model::WithdrawalTxOutput {
                    txid,
                    output_index,
                    request_id: request.request_id,
                };
                db.write_withdrawal_tx_output(&withdrawal_tx_output)
                    .await
                    .unwrap();
                if rng.gen_ratio(1, 2) {
                    let proposal = model::BitcoinWithdrawalOutput {
                        bitcoin_txid: txid,
                        output_index,
                        request_id: request.request_id,
                        stacks_txid: request.txid,
                        stacks_block_hash: request.block_hash,
                        bitcoin_chain_tip: self.random_block(rng).block_hash,
                        ..Faker.fake_with_rng(rng)
                    };
                    db.write_bitcoin_withdrawals_outputs(&[proposal])
                        .await
                        .unwrap();
                }
            }
            signer_prevout = txid;
        }
    }
}

/// Order is ignored, duplicates are not.
fn sorted<T: Debug>(rows: Vec<T>) -> Vec<String> {
    let mut rows: Vec<String> = rows.iter().map(|row| format!("{row:?}")).collect();
    rows.sort();
    rows
}

/// `DbRead::get_signer_utxo` as composed from the old SQL.
async fn legacy_signer_utxo(
    db: &PgStore,
    chain_tip: &BitcoinBlockHash,
) -> Option<(model::BitcoinTxId, i32, i64)> {
    let utxo = |output_type: model::TxOutputType, min_height: i64| async move {
        sqlx::query_as::<_, (model::BitcoinTxId, i32, i64)>(LEGACY_UTXO)
            .bind(chain_tip)
            .bind(min_height)
            .bind(output_type)
            .fetch_optional(db.pool())
            .await
            .unwrap()
    };
    let donation = || async {
        let height = sqlx::query_scalar::<_, i64>(LEGACY_DONATION_TXO_HEIGHT)
            .fetch_optional(db.pool())
            .await
            .unwrap()?;
        utxo(model::TxOutputType::Donation, height).await
    };

    let candidate = sqlx::query_as::<_, (model::BitcoinTxId, i64)>(LEGACY_UTXO_CANDIDATE)
        .fetch_optional(db.pool())
        .await
        .unwrap();
    let Some((txid, height)) = candidate else {
        return donation().await;
    };
    let min_candidate = (height as u64).saturating_sub(MAX_REORG_BLOCK_COUNT) as i64;
    let max_transactions = (MAX_MEMPOOL_PACKAGE_TX_COUNT * MAX_REORG_BLOCK_COUNT + 1) as i64;
    let previous = sqlx::query_scalar::<_, i64>(LEGACY_SIGNER_TX_CHAIN)
        .bind(height)
        .bind(max_transactions)
        .bind(txid)
        .bind(min_candidate)
        .fetch_optional(db.pool())
        .await
        .unwrap();
    let min_height = previous.unwrap_or(min_candidate);
    match utxo(model::TxOutputType::SignersOutput, min_height).await {
        Some(found) => Some(found),
        None => donation().await,
    }
}

async fn assert_queries_match(db: &PgStore, world: &World, rng: &mut StdRng) {
    let unknown = BitcoinBlockRef {
        block_hash: BitcoinBlock::new_genesis().block_hash,
        block_height: 110u64.into(),
    };
    let bitcoin_tips = world
        .tree
        .blocks
        .iter()
        .map(|block| BitcoinBlockRef {
            block_hash: block.block_hash,
            block_height: block.block_height,
        })
        .chain([unknown]);

    for tip in bitcoin_tips {
        for window in [0u16, 2, 1000] {
            let expected = sqlx::query_scalar::<_, Option<i64>>(LEGACY_COMPUTE_WITHDRAWN_TOTAL)
                .bind(tip.block_hash)
                .bind(i32::from(window))
                .fetch_one(db.pool())
                .await
                .unwrap()
                .unwrap_or(0);
            let actual = db
                .compute_withdrawn_total(&tip.block_hash, window)
                .await
                .unwrap();
            assert_eq!(actual, expected as u64, "compute_withdrawn_total");

            for signer in &world.signers[..2] {
                let expected =
                    sqlx::query_as::<_, model::DepositSigner>(LEGACY_DEPOSIT_SIGNER_DECISIONS)
                        .bind(tip.block_hash)
                        .bind(i32::from(window))
                        .bind(signer)
                        .fetch_all(db.pool())
                        .await
                        .unwrap();
                let actual = db
                    .get_deposit_signer_decisions(&tip.block_hash, window, signer)
                    .await
                    .unwrap();
                assert_eq!(
                    sorted(actual),
                    sorted(expected),
                    "get_deposit_signer_decisions"
                );

                let expected = sqlx::query_as::<_, model::WithdrawalSigner>(
                    LEGACY_WITHDRAWAL_SIGNER_DECISIONS,
                )
                .bind(tip.block_hash)
                .bind(i32::from(window))
                .bind(signer)
                .fetch_all(db.pool())
                .await
                .unwrap();
                let actual = db
                    .get_withdrawal_signer_decisions(&tip.block_hash, window, signer)
                    .await
                    .unwrap();
                assert_eq!(
                    sorted(actual),
                    sorted(expected),
                    "get_withdrawal_signer_decisions"
                );
            }

            for threshold in 0u16..=3 {
                let unlock_height =
                    *tip.block_height as i32 + DEPOSIT_LOCKTIME_BLOCK_BUFFER as i32 + 1;
                let expected = sqlx::query_as::<_, model::DepositRequest>(
                    LEGACY_PENDING_ACCEPTED_DEPOSIT_REQUESTS,
                )
                .bind(tip.block_hash)
                .bind(i32::from(window))
                .bind(i32::from(threshold))
                .bind(unlock_height)
                .fetch_all(db.pool())
                .await
                .unwrap();
                let actual = db
                    .get_pending_accepted_deposit_requests(&tip, window, threshold)
                    .await
                    .unwrap();
                assert_eq!(
                    sorted(actual),
                    sorted(expected),
                    "get_pending_accepted_deposit_requests"
                );
            }
        }

        // Blocks at their own height and at a wrong one.
        for block in world.tree.blocks.choose_multiple(rng, 6) {
            for height in [*block.block_height, *block.block_height + 1] {
                let block_ref = BitcoinBlockRef {
                    block_hash: block.block_hash,
                    block_height: height.into(),
                };
                let height_diff = tip.block_height.saturating_sub(block_ref.block_height);
                let expected =
                    sqlx::query_scalar::<_, bool>(LEGACY_IN_CANONICAL_BITCOIN_BLOCKCHAIN)
                        .bind(tip.block_hash)
                        .bind(block_ref.block_hash)
                        .bind(*height_diff as i64)
                        .bind(height as i64)
                        .fetch_one(db.pool())
                        .await
                        .unwrap();
                let actual = db
                    .in_canonical_bitcoin_blockchain(&tip, &block_ref)
                    .await
                    .unwrap();
                assert_eq!(actual, expected, "in_canonical_bitcoin_blockchain");
            }
        }

        let expected = legacy_signer_utxo(db, &tip.block_hash).await;
        let actual = db
            .get_signer_utxo(&tip.block_hash)
            .await
            .unwrap()
            .map(|utxo| {
                let output_index = utxo.outpoint.vout as i32;
                (utxo.outpoint.txid.into(), output_index, utxo.amount as i64)
            });
        assert_eq!(actual, expected, "get_signer_utxo");
    }
}

/// The rewritten queries match the old SQL with no marking, after marking,
/// and after a reorg, with unmarked blocks on top.
#[tokio::test]
async fn rewritten_queries_match_previous_versions_across_reorgs() {
    let db = testing::storage::new_test_database().await;
    let mut rng = get_rng();
    let mut world = World::new(&db, &mut rng).await;

    assert_queries_match(&db, &world, &mut rng).await;

    for _ in 0..2 {
        let chain_tip = world.random_block(&mut rng).block_hash;
        db.set_canonical_bitcoin_blockchain(&chain_tip)
            .await
            .unwrap();
        world.tree.grow(&db, &mut rng, 2).await;
        assert_queries_match(&db, &world, &mut rng).await;
    }

    testing::storage::drop_db(db).await;
}

// The old SQL, as the reference.
const LEGACY_COMPUTE_WITHDRAWN_TOTAL: &str = r#"
            SELECT SUM(bto.amount)::BIGINT
            FROM sbtc_signer.bitcoin_tx_outputs AS bto
            JOIN sbtc_signer.bitcoin_transactions AS bt
              ON bt.txid = bto.txid
            JOIN bitcoin_blockchain_of($1, $2) AS bbo
              ON bbo.block_hash = bt.block_hash
            WHERE bto.output_type = 'withdrawal'
            "#;

const LEGACY_IN_CANONICAL_BITCOIN_BLOCKCHAIN: &str = r#"
            WITH RECURSIVE tx_block_chain AS (
                SELECT
                    block_hash
                  , block_height
                  , parent_hash
                  , 0 AS counter
                FROM sbtc_signer.bitcoin_blocks
                WHERE block_hash = $1

                UNION ALL

                SELECT
                    child.block_hash
                  , child.block_height
                  , child.parent_hash
                  , parent.counter + 1
                FROM sbtc_signer.bitcoin_blocks AS child
                JOIN tx_block_chain AS parent
                  ON child.block_hash = parent.parent_hash
                WHERE parent.counter <= $3
            )
            SELECT EXISTS (
                SELECT TRUE
                FROM tx_block_chain AS tbc
                WHERE tbc.block_hash = $2
                  AND tbc.block_height = $4
            );
        "#;

const LEGACY_DEPOSIT_SIGNER_DECISIONS: &str = r#"
            WITH target_block AS (
                SELECT blocks.block_hash, blocks.created_at
                FROM sbtc_signer.bitcoin_blockchain_of($1, $2) chain
                JOIN sbtc_signer.bitcoin_blocks blocks USING (block_hash)
                ORDER BY chain.block_height ASC
                LIMIT 1
            )
            SELECT
                ds.txid
              , ds.output_index
              , ds.signer_pub_key
              , ds.can_sign
              , ds.can_accept
            FROM sbtc_signer.deposit_signers ds
            WHERE ds.signer_pub_key = $3
              AND ds.created_at >= (SELECT created_at FROM target_block)
            "#;

const LEGACY_WITHDRAWAL_SIGNER_DECISIONS: &str = r#"
            WITH target_block AS (
                SELECT blocks.block_hash, blocks.created_at
                FROM sbtc_signer.bitcoin_blockchain_of($1, $2) chain
                JOIN sbtc_signer.bitcoin_blocks blocks USING (block_hash)
                ORDER BY chain.block_height ASC
                LIMIT 1
            )
            SELECT
                ws.request_id
              , ws.txid
              , ws.block_hash
              , ws.signer_pub_key
              , ws.is_accepted

            FROM sbtc_signer.withdrawal_signers ws
            WHERE ws.signer_pub_key = $3
              AND ws.created_at >= (SELECT created_at FROM target_block)
            "#;

const LEGACY_PENDING_ACCEPTED_DEPOSIT_REQUESTS: &str = r#"
            WITH transactions_in_window AS (
                SELECT
                    transactions.txid
                  , blocks_in_window.block_height
                FROM bitcoin_blockchain_of($1, $2) AS blocks_in_window
                JOIN sbtc_signer.bitcoin_transactions transactions ON
                    transactions.block_hash = blocks_in_window.block_hash
            ),
            -- First we get all the deposits that are accepted by enough signers
            accepted_deposits AS (
                SELECT
                    deposit_requests.txid
                  , deposit_requests.output_index
                  , deposit_requests.spend_script
                  , deposit_requests.reclaim_script_hash
                  , deposit_requests.recipient
                  , deposit_requests.amount
                  , deposit_requests.max_fee
                  , deposit_requests.lock_time
                  , deposit_requests.key_set_id
                  , deposit_requests.sender_script_pub_keys
                FROM transactions_in_window transactions
                JOIN sbtc_signer.deposit_requests deposit_requests USING(txid)
                JOIN sbtc_signer.deposit_signers signers USING(txid, output_index)
                WHERE
                    signers.can_accept
                    AND signers.can_sign
                    AND (transactions.block_height + deposit_requests.lock_time) >= $4
                GROUP BY deposit_requests.txid, deposit_requests.output_index
                HAVING COUNT(signers.txid) >= $3
            )
            -- Then we only consider the ones not swept yet (in the canonical chain)
            SELECT accepted_deposits.*
            FROM accepted_deposits
            LEFT JOIN sbtc_signer.bitcoin_tx_inputs AS bti
              ON bti.prevout_txid = accepted_deposits.txid
             AND bti.prevout_output_index = accepted_deposits.output_index
            LEFT JOIN transactions_in_window
              ON bti.txid = transactions_in_window.txid
            GROUP BY
                accepted_deposits.txid
              , accepted_deposits.output_index
              , accepted_deposits.spend_script
              , accepted_deposits.reclaim_script_hash
              , accepted_deposits.recipient
              , accepted_deposits.amount
              , accepted_deposits.max_fee
              , accepted_deposits.lock_time
              , accepted_deposits.key_set_id
              , accepted_deposits.sender_script_pub_keys
            HAVING
                COUNT(transactions_in_window.txid) = 0
            "#;

const LEGACY_UTXO_CANDIDATE: &str = r#"
            WITH confirmed_sweeps AS (
                SELECT
                    prevout_txid
                  , prevout_output_index
                FROM sbtc_signer.bitcoin_tx_inputs
                JOIN sbtc_signer.bitcoin_transactions AS bt USING (txid)
                WHERE prevout_type = 'signers_input'
            )
            SELECT
                bo.txid
              , bb.block_height
            FROM sbtc_signer.bitcoin_tx_outputs AS bo
            JOIN sbtc_signer.bitcoin_transactions AS bt USING (txid)
            JOIN sbtc_signer.bitcoin_blocks AS bb USING (block_hash)
            LEFT JOIN confirmed_sweeps AS cs
              ON cs.prevout_txid = bo.txid
              AND cs.prevout_output_index = bo.output_index
            WHERE cs.prevout_txid IS NULL
              AND bo.output_type = 'signers_output'
            ORDER BY bb.block_height DESC
            LIMIT 1;
            "#;

const LEGACY_SIGNER_TX_CHAIN: &str = r#"
            WITH RECURSIVE signer_inputs AS (
                SELECT
                    bti.txid
                  , bti.prevout_txid
                  , MIN(bb.block_height) AS block_height
                FROM sbtc_signer.bitcoin_tx_inputs AS bti
                JOIN sbtc_signer.bitcoin_transactions USING (txid)
                JOIN sbtc_signer.bitcoin_blocks AS bb USING (block_hash)
                WHERE bti.prevout_type = 'signers_input'
                  AND bb.block_height <= $1
                GROUP BY bti.txid, bti.prevout_txid
            ),
            tx_chain AS (
                SELECT
                    si.txid
                  , si.prevout_txid
                  , si.block_height
                  , 1 AS tx_count
                FROM signer_inputs AS si
                WHERE si.txid = $3

                UNION ALL

                SELECT
                    si.txid
                  , si.prevout_txid
                  , si.block_height
                  , tc.tx_count + 1
                FROM signer_inputs AS si
                JOIN tx_chain AS tc
                  ON tc.prevout_txid = si.txid
                WHERE tc.tx_count < $2
            )
            SELECT block_height
            FROM tx_chain
            WHERE block_height <= $4
            ORDER BY block_height DESC
            LIMIT 1;
            "#;

const LEGACY_DONATION_TXO_HEIGHT: &str = r#"
            SELECT bb.block_height
            FROM sbtc_signer.bitcoin_tx_outputs AS bo
            JOIN sbtc_signer.bitcoin_transactions AS bt USING (txid)
            JOIN sbtc_signer.bitcoin_blocks AS bb USING (block_hash)
            WHERE bo.output_type = 'donation'
            ORDER BY bb.block_height ASC
            LIMIT 1;
            "#;

const LEGACY_UTXO: &str = r#"
            WITH bitcoin_blockchain AS (
                SELECT block_hash
                FROM bitcoin_blockchain_until($1, $2)
            ),
            confirmed_sweeps AS (
                SELECT
                    prevout_txid
                  , prevout_output_index
                FROM sbtc_signer.bitcoin_tx_inputs
                JOIN sbtc_signer.bitcoin_transactions AS bt USING (txid)
                JOIN bitcoin_blockchain AS bb USING (block_hash)
                WHERE prevout_type = 'signers_input'
            )
            SELECT
                bo.txid
              , bo.output_index
              , bo.amount
              , sks.key_set_id
              , sks.signer_public_keys
              , sks.signatures_required
            FROM sbtc_signer.bitcoin_tx_outputs AS bo
            JOIN sbtc_signer.bitcoin_transactions AS bt USING (txid)
            JOIN bitcoin_blockchain AS bb USING (block_hash)
            JOIN sbtc_signer.signer_key_sets AS sks USING (script_pubkey)
            LEFT JOIN confirmed_sweeps AS cs
              ON cs.prevout_txid = bo.txid
              AND cs.prevout_output_index = bo.output_index
            WHERE cs.prevout_txid IS NULL
              AND bo.output_type = $3
            ORDER BY bo.amount DESC
            LIMIT 1;
            "#;
