//! Entries into the withdrawn table.
//!
//! The table holds three kinds of items, told apart by the partition key:
//! accepted amounts summed per sweep height, one marker per counted request
//! id, and the bitcoin height at which counting started.

use serde::{Deserialize, Serialize};

use super::{EntryTrait, KeyTrait, PrimaryIndex, PrimaryIndexTrait};

/// Kind of the items holding the accepted total at a sweep height.
pub const TOTAL_KIND: &str = "total";
/// Kind of the items marking a request id as counted.
pub const COUNTED_KIND: &str = "counted";
/// Kind of the single item holding the height counting started at.
pub const COUNTING_SINCE_KIND: &str = "counting_since";
/// Attribute holding the accepted total of a total item.
pub const TOTAL_ATTRIBUTE: &str = "Total";
/// Attribute holding the height of the counting since item.
pub const HEIGHT_ATTRIBUTE: &str = "Height";

/// Withdrawn table entry key. This is the primary index key.
#[derive(Clone, Default, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct WithdrawnEntryKey {
    /// The kind of the item.
    pub kind: String,
    /// Sweep height for total items, request id for counted items, and
    /// zero for the counting since item.
    pub id: u64,
}

/// Withdrawn table entry.
#[derive(Clone, Default, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct WithdrawnEntry {
    /// Withdrawn entry key.
    #[serde(flatten)]
    pub key: WithdrawnEntryKey,
    /// Sum of the accepted withdrawal amounts, set only on total items.
    #[serde(default)]
    pub total: u64,
    /// Height counting started at, set only on the counting since item.
    #[serde(default)]
    pub height: Option<u64>,
}

/// Implements the key trait for the withdrawn entry key.
impl KeyTrait for WithdrawnEntryKey {
    /// The type of the partition key.
    type PartitionKey = String;
    /// The type of the sort key.
    type SortKey = u64;
    /// The table field name of the partition key.
    const PARTITION_KEY_NAME: &'static str = "Kind";
    /// The table field name of the sort key.
    const SORT_KEY_NAME: &'static str = "Id";
}

/// Implements the entry trait for the withdrawn entry.
impl EntryTrait for WithdrawnEntry {
    /// The type of the key for this entry type.
    type Key = WithdrawnEntryKey;
    /// Extract the key from the withdrawn entry.
    fn key(&self) -> Self::Key {
        self.key.clone()
    }
}

/// Primary index struct.
pub struct WithdrawnTablePrimaryIndexInner;
/// Withdrawn table primary index type.
pub type WithdrawnTablePrimaryIndex = PrimaryIndex<WithdrawnTablePrimaryIndexInner>;
/// Definition of Primary index trait.
impl PrimaryIndexTrait for WithdrawnTablePrimaryIndexInner {
    type Entry = WithdrawnEntry;
    fn table_name(settings: &crate::context::Settings) -> &str {
        &settings.withdrawn_table_name
    }
}
