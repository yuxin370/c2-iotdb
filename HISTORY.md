# History and upstream baseline

本仓库以一个无父提交的根提交同时导入 Apache IoTDB 与 Apache TsFile。后续优化提交只记录相对这两个上游 Git tree 的修改，因此 `upstream-baseline..main` 是本项目完整且可审计的优化差异。

## Baseline identity

| Component | Upstream | Branch at import | Commit | Git tree in `upstream-baseline` |
| --- | --- | --- | --- | --- |
| IoTDB | `https://github.com/apache/iotdb` | `master` | `5bb15d980f4d7dade278eaa3b0d29b2af5cbd91b` | `8557d537ccbd1db3030943dab7e26ace0a75d4b7` |
| TsFile | `https://github.com/apache/tsfile.git` | `develop` | `0ae3e7526138794b6243b44d50777e2bb5579ec0` | `e586038c8b25e8d7b9e3b3fe2f0dc5961d4e6dae` |

The annotated tag `upstream-baseline` resolves to root commit `62a8a75e5635689959e40aa9d3ffd827fb170acf`.

## Replayed optimization commits

The source commits were replayed with a directory prefix. Their messages, authors, and author dates are preserved; their commit IDs necessarily changed because their paths and parent history changed. Matching Git tree IDs at every checkpoint verify that the corresponding component content is identical.

### TsFile

| Original commit | Combined commit | Subject |
| --- | --- | --- |
| `ff572defdddc65be6ecdb6c127cc4fb8f7bd7428` | `0a28ace7f007830ba7b6d14e1dcbceeaf28aa24c` | Add segmented and delta encoded columns |
| `6a8a30fa21ebe74f2df591dffd7a1203a08f909c` | `f6d1b7d85f2eeae7f0187fd01d04af140d9cb915` | Decode encoded pages directly into columns |
| `e87a71af963c3e7f591a444a8df96585003625e9` | `eac93e741b560afe0e10f569e9296b186a04a087` | Stream encoded page ranges without row selections |
| `3bba529d278b4a10949c4964cc6bc588b5402668` | `27c068175d2536b15785a2fd702fcfc5f96b3918` | Add TS_2DIFF pack sum summaries |

The meaningful TsFile working-tree follow-up was consolidated as `36f0544b5b5c86544ea8223b52156a9dfd1fd93b` (`Reuse filtered delta pack summaries`). Incidental Spotless-only XML self-closing-tag whitespace was not imported.

### IoTDB

| Original commit | Combined commit | Subject |
| --- | --- | --- |
| `5dc31b40b55901cc9cd0f241010be47ef071c181` | `e4dfd4a9f4c1395efdb4c4414bf20a188c1aa983` | Preserve encoded columns through scans and joins |
| `a8d901e9b33cb8a027aeb84106d78693e4e62ac1` | `b5d61d0ca00782bac3af844e59a88ed97617ef97` | Aggregate encoded columns without materialization |
| `6e3305d71b151f7e73ecccdad79d4abf75e28da8` | `062220cb5603abfe497b4a2c35b0213984fcb65c` | Transform encoded columns without expansion |
| `1172ea004c7a460630bd054fb615e63ed76f6b13` | `894a57667316e2d3b26bf1a53d3220dd92dcec44` | Transform encoded segments with scalar kernels |
| `34fa14ab61b7469c5dcb238c0195b24a65080508` | `4028db23edbc8f79f0695e9eff571a709fdfc0b6` | Consume TS_2DIFF pack summaries in sum and avg |

The remaining IoTDB working-tree follow-up, including its new regression test, was consolidated as `32e4ddb5c546f99a0a09ebf850587be646e111f7` (`Preserve encoded columns through filtering`).

## Verification

Run the repository-local checks:

```bash
./scripts/verify-history.sh
```

To independently compare the imported subtrees with GitHub, fetch the exact upstream commits into temporary verification refs and compare their tree IDs:

```bash
git fetch iotdb-upstream 5bb15d980f4d7dade278eaa3b0d29b2af5cbd91b:refs/verify/iotdb-baseline
git fetch tsfile-upstream 0ae3e7526138794b6243b44d50777e2bb5579ec0:refs/verify/tsfile-baseline

git rev-parse refs/verify/iotdb-baseline^{tree}
git rev-parse upstream-baseline:iotdb
git rev-parse refs/verify/tsfile-baseline^{tree}
git rev-parse upstream-baseline:tsfile
```

Each pair must print the same tree ID shown in the baseline table.
