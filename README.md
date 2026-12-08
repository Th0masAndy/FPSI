# FPSI
FPSI implements fuzzy matching for two private sets. It includes the two-sided assumption protocol [S\&P'26](https://ieeexplore.ieee.org/abstract/document/11573503) and the one-sided assumption protocol [CCS'26](https://arxiv.org/abs/2608.17770). 


> Note: This project is experimental and primarily intended for research use. Adjust parameters according to your hardware and dataset sizes.

## Requirements

Linux x86-64 with AVX2, AES-NI, PCLMUL and SSE4.1; GCC/G++ 13+, CMake 3.24+ and Git.
Install the build tools on Ubuntu 24.04:

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake git curl autoconf automake libtool \
    pkg-config libfmt-dev libssl-dev libgmp-dev ca-certificates
```

## Build

From the project root:

```bash
./scripts/build.sh
# Executable: ./build/fpsi
```

Dependencies are pinned to the versions used by the September 2, 2026 baseline
and built automatically in Release mode. AVX-512 IFMA is not required.

To rebuild FPSI after editing its code:

```bash
cmake --build build -j 12
```

## Docker (optional)

```bash
docker build -t fpsi .
docker run --rm -it fpsi
```

## Command-line Options

Show all options:

```bash
./build/fpsi -h
```

| Flag | Meaning | Values / Notes |
|---|---|---|
| `-type` | Protocol | `0`: one-sided (default), `1`: two-sided |
| `-p` | Distance metric | `0`: $L_\infty$ (default), `1`: $L_1$, `2`: $L_2$ |
| `-assumption` | One-sided assumption | `0`: unique cell (default), `1`: unique block |
| `-prefix` | Prefix optimization | flag; when enabled, `delta` must be a power of two |
| `-offset` | Cell-offset ssFMat | unique cell on either side; supports all three metrics |
| `-ca` | Cardinality only | requires `-offset`; counts each matching sender element once |
| `-sp` | Sender privacy | cell-offset ssFMat; unique cell on either side; supports all three metrics |
| `-sender` | One-sided protocol direction | flag; sender-sided unique cell; omitted = receiver-sided |
| `-n` | Input set size per party | integer; takes precedence over `-nn` |
| `-nn` | log2 of input set size | `n = 2^nn`; default `10` (1,024 points per party) |
| `-d` | Dimension | integer, default `2` |
| `-delta` | Distance threshold | integer, default `2` |
| `-inter` | Number of planted matches | integer, default `4` |
| `-try` | Number of benchmark runs | integer, default `1` |
| `-v` | Verbose output | `0`: off (default), `1`: on |
| `-h`, `--help` | Help | print options and exit |

`-sender` applies to `-type 0 -assumption 0`. Combining `-sender` with
`-prefix` supports only `-p 0`.

`-offset` applies to `-type 0 -assumption 0` and cannot be combined with
`-prefix`. Add `-sender` for the sender-sided unique-cell assumption; all three
metrics are supported. Its ssFMat (secret-shared Fuzzy Matching) stage outputs
candidate matching bits as XOR shares. Standard FPSI then transfers matching
sender elements; `-ca` combines candidates privately and reveals only their
distinct sender count. `-sp` instead reveals which receiver elements have a
fuzzy match, without revealing matching sender elements. It uses cell-offset
ssFMat automatically and cannot be combined with `-ca` or `-prefix`.

## Usage Examples

Run the default one-sided protocol:

```bash
./build/fpsi -type 0 -p 0 -nn 8 -d 2 -delta 16 -inter 8 -v 1
```

Run the two-sided protocol:

```bash
./build/fpsi -type 1 -p 2 -nn 8 -d 2 -delta 16 -inter 8 -v 1
```

Enable prefix optimization:

```bash
./build/fpsi -type 0 -p 0 -nn 8 -d 2 -delta 16 -inter 8 -prefix -v 1
```

Run cell-offset FPSI, or output only its cardinality:

```bash
./build/fpsi -offset -p 2 -nn 8 -d 2 -delta 16 -inter 8
./build/fpsi -offset -ca -p 2 -nn 8 -d 2 -delta 16 -inter 8
```

Run FPSI with sender privacy:

```bash
./build/fpsi -sp -p 2 -nn 8 -d 2 -delta 16 -inter 8
```

Use the sender-sided unique-cell assumption:

```bash
./build/fpsi -offset -sender -p 2 -nn 8 -d 2 -delta 16 -inter 8
./build/fpsi -offset -ca -sender -p 2 -nn 8 -d 2 -delta 16 -inter 8
./build/fpsi -sp -sender -p 2 -nn 8 -d 2 -delta 16 -inter 8
```

------------------------------------------------------------------------

## Baseline Implementations

The following baseline implementations are used for comparison.

------------------------------------------------------------------------

### van Baarsen and Pu (EUROCRYPT 2024)

[Code](https://github.com/sihangpu/fuzzy_PSI) | [Paper](https://eprint.iacr.org/2024/330)

------------------------------------------------------------------------

### Gao et al. (ASIACRYPT 2024)

[Code](https://github.com/ql70ql70/Fuzzy-Private-Set-Intersection-from-Fuzzy-Mapping) |   [Paper](https://eprint.iacr.org/2024/1462)

------------------------------------------------------------------------

### Dang et al. (CCS 2025)

[Code](https://github.com/zhouxv/ourFuzzyPSI-C) | [Paper](https://eprint.iacr.org/2025/1796)

------------------------------------------------------------------------

### Bui et al. (ASIACRYPT 2025)

[Code](https://github.com/phuocchubeo123/SaPSI) | [Paper](https://eprint.iacr.org/2025/907.pdf)



## Acknowledgements
Parts of this codebase (for prefix optimization) are adapted from [zhouxv/ourFuzzyPSI-C](https://github.com/zhouxv/ourFuzzyPSI-C)

We also thank Peter Rindal for the open-source [secure-join](https://github.com/ladnir/secure-join) and [volePSI](https://github.com/ladnir/volepsi) libraries used by this project.

## Citation

If you make use of our work, please consider citing us:

```bibtex
@inproceedings{
  title={Efficient fuzzy private set intersection from secret-shared OPRF},
  author={Yang, Xinpeng and Hao, Meng and Weng, Chenkai and Deng, Robert H and Wen, Yonggang and Zhang, Tianwei},
  booktitle={2026 IEEE Symposium on Security and Privacy (SP)},
  pages={2442--2461},
  year={2026},
  organization={IEEE}
}

@inproceedings{
  title={Efficient Fuzzy PSI under One-Sided Assumptions},
  author={Yang, Xinpeng and Hao, Meng and Jia, Yanxue and Weng, Chenkai and Wen, Yonggang and Zhang, Tianwei},
  booktitle={Proceedings of the 2026 ACM SIGSAC Conference on Computer and Communications Security},
  year={2026},
  publisher={ACM}
}

@inproceedings{yang2027efficient,
  title={Efficient Fuzzy PSI and Its Extensions from Secret-shared Fuzzy Matching},
  author={Yang, Xinpeng and Hao, Meng and Jia, Yanxue and Weng, Chenkai and Wen, Yonggang and Zhang, Tianwei},
  booktitle={36th USENIX Security Symposium (USENIX Security 27)},
  year={2027}
}
```
