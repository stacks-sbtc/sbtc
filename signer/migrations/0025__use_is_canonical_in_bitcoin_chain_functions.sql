-- is_canonical marks exactly the ancestors of the latest processed chain tip, so a canonical block's ancestors form a height range.
CREATE INDEX ix_bitcoin_blocks_canonical_block_height
    ON sbtc_signer.bitcoin_blocks (block_height)
    WHERE is_canonical;

CREATE OR REPLACE FUNCTION sbtc_signer.bitcoin_blockchain_of (
    chain_tip BYTEA,
    max_depth INT
)
RETURNS TABLE (
    block_hash BYTEA,
    parent_hash BYTEA,
    block_height BIGINT
)
AS $$
BEGIN
    RETURN QUERY
    WITH RECURSIVE walk AS (
        SELECT
            blocks.block_hash
          , blocks.parent_hash
          , blocks.block_height
          , blocks.is_canonical
          , 1 AS depth
        FROM sbtc_signer.bitcoin_blocks AS blocks
        WHERE blocks.block_hash = chain_tip

        UNION ALL

        SELECT
            parent.block_hash
          , parent.parent_hash
          , parent.block_height
          , parent.is_canonical
          , child.depth + 1
        FROM sbtc_signer.bitcoin_blocks AS parent
        JOIN walk AS child
          ON parent.block_hash = child.parent_hash
        WHERE child.is_canonical IS NOT TRUE
          AND child.depth < max_depth
    )
    SELECT
        walk.block_hash
      , walk.parent_hash
      , walk.block_height
    FROM walk
    WHERE walk.is_canonical IS NOT TRUE

    UNION ALL

    -- GREATEST keeps the chain tip when max_depth < 1.
    SELECT
        blocks.block_hash
      , blocks.parent_hash
      , blocks.block_height
    FROM walk AS joint
    JOIN sbtc_signer.bitcoin_blocks AS blocks
      ON blocks.is_canonical
     AND blocks.block_height <= joint.block_height
     AND blocks.block_height > joint.block_height - (GREATEST(max_depth, 1) - joint.depth + 1)
    WHERE joint.is_canonical;
END;
$$ LANGUAGE plpgsql STABLE;

CREATE OR REPLACE FUNCTION sbtc_signer.bitcoin_blockchain_until (
    chain_tip BYTEA,
    min_block_height BIGINT
)
RETURNS TABLE (
    block_hash BYTEA,
    parent_hash BYTEA,
    block_height BIGINT
)
AS $$
BEGIN
    RETURN QUERY
    WITH RECURSIVE walk AS (
        SELECT
            blocks.block_hash
          , blocks.parent_hash
          , blocks.block_height
          , blocks.is_canonical
        FROM sbtc_signer.bitcoin_blocks AS blocks
        WHERE blocks.block_hash = chain_tip

        UNION ALL

        SELECT
            parent.block_hash
          , parent.parent_hash
          , parent.block_height
          , parent.is_canonical
        FROM sbtc_signer.bitcoin_blocks AS parent
        JOIN walk AS child
          ON parent.block_hash = child.parent_hash
        WHERE child.is_canonical IS NOT TRUE
          AND child.block_height > min_block_height
    )
    SELECT
        walk.block_hash
      , walk.parent_hash
      , walk.block_height
    FROM walk
    WHERE walk.is_canonical IS NOT TRUE

    UNION ALL

    -- LEAST keeps the chain tip when it is below min_block_height.
    SELECT
        blocks.block_hash
      , blocks.parent_hash
      , blocks.block_height
    FROM walk AS joint
    JOIN sbtc_signer.bitcoin_blocks AS blocks
      ON blocks.is_canonical
     AND blocks.block_height <= joint.block_height
     AND blocks.block_height >= LEAST(min_block_height, joint.block_height)
    WHERE joint.is_canonical;
END;
-- Callers walk back from recent heights. At 1000 rows the planner hashes
-- whole tables.
$$ LANGUAGE plpgsql STABLE ROWS 50;
