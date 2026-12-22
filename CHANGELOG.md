# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-22

The generated API is updated to the spec in the official Python SDK 0.0.82
(from 0.0.81): 222 operations and 2,114 models.

### Added

- Two agentic-commerce operations (`agentic-commerce` feature), each one
  call in place of several:
  - `autofill_transaction` (`POST /icc/v1/autofill`) creates a purchase
    intent and retrieves payment credentials for a consumer whose card is
    already enrolled.
  - `credentials_for_instruction` (`POST /icc/v1/credentials-for-instruction`)
    also enrolls the consumer and card when needed.

  Both require message-level encryption of the request and the response.
- New request and response fields and models across the agentic-commerce,
  boarding, capture-context, invoicing, reporting, risk and transactions
  APIs. For example, a completed `retrieve_payment_credentials` response
  now includes `network`, `pan_last_four`, `pan_expiration_month`,
  `pan_expiration_year` and `payment_account_reference`.

### Changed

- Some generated models are renamed, because the spec gave them new names.
  The fields that hold them keep their names; only the type changes:

  | Old name | New name |
  |---|---|
  | `CommerceSolutionsProductsTokenManagementConfigurationInformationConfigurationsVault` | `TokenManagementConfigurationInformationConfigurationsVault` |
  | `PaymentsProductsServiceFeeConfigurationInformationConfigurationsMerchantInformation` | `ConfigurationsMerchantInformation` |
  | `UnderwritingConfigurationOrganizationInformationBusinessInformationDirectorInformation` | `UnderwritingConfigurationDirectorInformation` |
  | `InvoicingV2InvoiceSettingsGet200ResponseInvoiceSettingsInformationCustomRedirectUrls` | `InvoiceSettingsInformationCustomRedirectUrls` |
  | `ReportingV3InterchangeClearingLevelDetailsGet200ResponseInterchangeClearingLevelDetails` | `InterchangeClearingLevelDetails` |
  | `UnifiedRiskPost201ResponseResultsRiskinsightsPackagesTransactionInsightsInsights` | `RiskinsightsPackagesTransactionInsightsInsights` |
  | `UnifiedRiskPost201ResponseResultsRiskinsightsPackagesTransactionInsightsInsightsWarnings` | `TransactionInsightsInsightsWarnings` |
  | `TssV2TransactionsGet200ResponseConsumerAuthenticationInformationStrongAuthentication` | `ConsumerAuthenticationInformationStrongAuthentication` |
  | `TssV2TransactionsPost201ResponseEmbeddedTransactionSummaries` | `TransactionSummaries` |

- Fields whose type changed to a different model:
  - `AgenticCardEnrollmentRequest`: `device_information` is now
    `Iccv1tokensEnrollDeviceInformation` and `payment_information` is
    `Iccv1tokensEnrollPaymentInformation`.
  - `Iccv1instructionsinstructionIdcredentialsOrderInformation`:
    `line_items` is now
    `Vec<Iccv1instructionsinstructionIdcredentialsTransactionDataOrderInformationLineItems>`.
  - `PtsV2PaymentsRefundPost201Response` and
    `PtsV2CapturesRefundsPost201Response`: `processing_information` is now
    `PtsV2PaymentsRefundPost201ResponseProcessingInformation`, no longer the
    capture response's type.
- Removed and renamed fields:
  - `property_name` is removed from the three pending (202) purchase-intent
    responses: `AgenticPendingPurchaseIntentResponse202`,
    `AgenticPendingUpdatePurchaseIntentResponse202` and
    `AgenticPendingCancelPurchaseIntentResponse202`.
  - `authorization` is removed from
    `AgenticRetrievePaymentCredentialsResponse200TransactionResponseComplete`.
  - `Riskv1decisionsAggregatorInformation::service_provider_name` is now
    `service_providername`, sent as `serviceProvidername`.
  - `Ucv1sessionsDataAggregatorInformation::service_providername` is now
    `service_provider_name`, sent as `serviceProviderName`.
- More operations support message-level encryption: BIN lookup
  (`get_account_info`), the four capture-context generators
  (`generate_capture_context`, `generate_flex_api_capture_context`,
  `generate_unified_checkout_capture_context` and
  `generate_unified_checkout_v1_capture_context`), and the responses of the
  two transient-token transaction lookups. It is optional: with MLE turned on
  in the configuration they are now encrypted, where before they were sent in
  plaintext. With MLE off, nothing changes.
- Agentic-commerce `ipAddress` now accepts IPv6 addresses. It no longer
  accepts several IPv4 addresses in one value.
- The order-level `orderInformation.amountDetails.taxDetails[].taxId` in
  `createPayment` is no longer limited to 15 characters, because
  Cybersource's own examples send 16.

### Security

- `serde_json` is updated to 1.0.157 in `Cargo.lock` for RUSTSEC-2026-0649,
  RUSTSEC-2026-0650 and RUSTSEC-2026-0659. Lock files are not published, so
  update `serde_json` in your own project as well.

## [0.2.0] - 2026-11-22

### Added

- Request validation. Request bodies are checked against the spec before
  they are sent: string lengths, patterns, numeric ranges, list sizes and
  required fields. A body that breaks them fails with the new
  `Error::Validation`, whose `ValidationError::violations()` gives every
  problem with its JSON field path, and nothing is sent. It is on by
  default; `Config::builder().validate_requests(false)` turns it off.
  Every generated request model implements `cybersource::validate::Validate`,
  so a body can also be checked by hand with `.validate()`.
- `Operation::validate`, which the pipeline runs before serializing the
  body. Hand-written operations inherit a default that accepts anything.

### Changed

- Requests are validated by default, so a body that 0.1 sent to
  Cybersource (and that Cybersource would reject) now fails locally with
  `Error::Validation` instead of `Error::Api`. Code that matches on
  `Error::Api` to report bad input should also handle `Error::Validation`.
- Constraints that Cybersource's own request examples break (for example
  2-character `administrativeArea` against "NSW", or 30-character sender
  names against 35-character ones) are not enforced, so validation does not
  reject requests Cybersource documents as valid.
- Patterns are compiled with the `regex` crate, now a dependency of the
  `server` feature. The spec's patterns are written for Java and
  JavaScript; those Rust cannot compile as written are repaired or skipped
  in `spec/codegen.toml`.

### Security

- `url` is updated to 2.5.9 in `Cargo.lock` for RUSTSEC-2026-0592 (a stack
  overflow in `Url::origin()` on nested `blob:` URLs), which reached the
  crate through `reqwest`. Lock files are not published, so update `url` in
  your own project as well.

## [0.1.0] - 2026-11-21

First release.

### Added

- The whole Cybersource REST API: 220 operations and 2,068 models,
  generated from the spec in the official Python SDK 0.0.81. Each API area
  has a feature flag.
- `Client` (async) and `BlockingClient`. `Client::new(config)` sends
  through reqwest and `BlockingClient::new(config)` through ureq;
  `with_transport` takes any other transport. The environment defaults to
  `Environment::Sandbox`, so production is always chosen explicitly.
  Operations are called through `Call` builders: await them, or call
  `.send()`. `send_with_response` adds the status, headers, correlation ID
  and ETag.
- Authentication: JWT with a shared secret (HS256), or with an RSA key or
  P12 file (RS256). Legacy HTTP Signature is behind `http-signature`. All
  of them are checked against vectors from the official SDK.
- Message-level encryption (RSA-OAEP-256 and A256GCM) of requests and
  responses, configurable per operation. Operations that require it are
  never sent in plaintext.
- Macros for request bodies: `build!` and `patch!`. Shortcuts for payment
  flows: `payment!`, `capture!`, `refund!`, `reversal!` and `void!`.
  Compile-time checked `amount!` and `currency!`.
- Typed payment statuses and `PaymentOutcome`. `Error::as_api` gives the
  API error with its status and body. `Error::outcome_unknown`
  flags timeouts and 5xx responses, and `ApiError::is_retry_safe`
  identifies operations that move money.
- Pagination (`Paged`/`Pager`), ETags, and opt-in `developerId`.
- Capture-context and transient-token verification (Microform, Unified
  Checkout and Flex API), with RS256 pinned and `exp` checked.
- Client-side Flex API tokenization (`flex`), which needs no features and
  no credentials. It is for native clients, because Cybersource rejects
  browser callers.
- Webhook signature verification.
- `tracing` spans, with card data, personal data and credentials redacted.
- Transports: `reqwest` (async; native and wasm), `ureq` (blocking),
  `fetch` (Cloudflare Workers, Deno and Node) and `wasi` (WASI 0.2).

[Unreleased]: https://github.com/lendsimple/cybersource-rs/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/lendsimple/cybersource-rs/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/lendsimple/cybersource-rs/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/lendsimple/cybersource-rs/releases/tag/v0.1.0
