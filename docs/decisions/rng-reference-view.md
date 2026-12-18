# Decision: compare historical return counts, never infer RNG origin

An optional offline report takes a validated API-return session and emits its
own versioned JSON. Do not put a synthetic reseed row, cause or estimated random
bytes in an observed-return stream: counts alone admit identical data from a
different cause. Keep capture v1/v2, replay, raw rows and default reports
unchanged. If independent cause evidence becomes available, version and
document that stronger claim separately. See the
[field guide](../kcrypto-drbg-field-guide.md) for the exact comparison,
historical source, grouping rules, coverage limitations and reproducible example.
