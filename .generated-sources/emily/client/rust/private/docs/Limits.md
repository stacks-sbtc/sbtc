# Limits

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**account_caps** | [**std::collections::HashMap<String, models::AccountLimits>**](AccountLimits.md) | Represents the individual limits for requests coming from different accounts. | 
**available_to_withdraw** | Option<**u64**> | Total amount of sBTC still available for withdrawals in the current window. Only accepted withdrawals count, by their sweep height. Null until every withdrawal in the window is counted. | [optional]
**peg_cap** | Option<**u64**> | Represents the total cap for all pegged-in BTC/sBTC. | [optional]
**per_deposit_cap** | Option<**u64**> | Per deposit cap. If none then there is no cap. | [optional]
**per_deposit_minimum** | Option<**u64**> | Per deposit minimum. If none then there is no minimum. | [optional]
**per_withdrawal_cap** | Option<**u64**> | Per withdrawal cap. If none then there is no cap. | [optional]
**rolling_withdrawal_blocks** | Option<**u64**> | Number of blocks that define the rolling withdrawal window. | [optional]
**rolling_withdrawal_cap** | Option<**u64**> | Maximum total sBTC that can be withdrawn within the rolling withdrawal window. | [optional]
**throttle_mode_initiator** | Option<**String**> | Name of key which triggered throttle mode (if throttle mode is active) | [optional]

[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


