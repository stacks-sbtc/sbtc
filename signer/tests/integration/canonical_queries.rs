//! The bitcoin chain functions return the same rows as before, for any
//! chain tip and canonical marking.

use std::collections::BTreeSet;
use std::collections::HashMap;

use rand::Rng as _;
use rand::rngs::StdRng;
use rand::seq::SliceRandom as _;

use signer::storage::DbWrite as _;
use signer::storage::model::BitcoinBlock;
use signer::storage::model::BitcoinBlockHash;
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
