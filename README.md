[![Readme Card](https://github-readme-stats-fast.vercel.app/api/pin/?username=cyclone-github&repo=yescrypt_crack&theme=gruvbox)](https://github.com/cyclone-github/yescrypt_crack/)

[![GitHub issues](https://img.shields.io/github/issues/cyclone-github/yescrypt_crack.svg)](https://github.com/cyclone-github/yescrypt_crack/issues)
[![License](https://img.shields.io/github/license/cyclone-github/yescrypt_crack.svg)](LICENSE)
[![GitHub release](https://img.shields.io/github/release/cyclone-github/yescrypt_crack.svg)](https://github.com/cyclone-github/yescrypt_crack/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/cyclone-github/yescrypt_crack.svg)](https://pkg.go.dev/github.com/cyclone-github/yescrypt_crack)
[![CI](https://github.com/cyclone-github/yescrypt_crack/actions/workflows/deps-ci.yml/badge.svg?branch=main)](https://github.com/cyclone-github/yescrypt_crack/actions/workflows/deps-ci.yml)

# yescrypt_crack - Cyclone's Yescrypt Cracker

Yescrypt_crack is a multithreaded yescrypt and gost-yescrypt hash cracker written in Go with CPU and OpenCL GPU acceleration.

I originally wrote this tool in 2025 since yescrypt had become the default /etc/shadow hash for many popular Linux distros such as Debian, Ubuntu, RHEL, Fedora, Arch, etc., and due to the very limited number of hash cracking tools that supported yescrypt at that time. Now we have several crackers to choose from which support yescrypt and gost-yescrypt: JtR, yescrypt_crack, mdxfind and hashcat.

**Note: v0.4.0-dev added beta support for OpenCL GPU acceleration.**

GPU mode is used by default when a supported OpenCL GPU is available. CPU mode can be selected using the `-cpu` flag.

All R&D has been performed on Debian 12/13 Linux. Cross-platform support for Windows 10/11 has been implemented and tested. Mac is not supported from v0.4.0 onward but is supported on v0.3.1. WSL is neither tested nor recommended. For best results, Linux is recommended.

## Installation

Yescrypt_crack can be compiled from source code using Go.

### Option 1: Download the latest release

Download: https://github.com/cyclone-github/yescrypt_crack/releases/latest

The v0.3.1 release is CPU-only. For OpenCL GPU support, use the latest development version.

### Option 2: Install the latest stable release using Go

If you have Go installed, the following command will automatically download, compile and install the latest stable release of yescrypt_crack.

```bash
go install -trimpath -ldflags="-s -w" github.com/cyclone-github/yescrypt_crack@latest
```

### Option 3: Install the latest development version using Go

If you want OpenCL GPU acceleration and the newest features and improvements before they are officially released, use the following command to download, compile and install yescrypt_crack directly from the repository's main branch.

Linux:

```bash
CGO_ENABLED=1 go install -trimpath -ldflags="-s -w" github.com/cyclone-github/yescrypt_crack@main
```

Windows:

```powershell
go install -trimpath -ldflags="-s -w" github.com/cyclone-github/yescrypt_crack@main
```

Linux OpenCL builds require CGO and a C compiler. GPU acceleration requires compatible GPU drivers and an OpenCL runtime.

### Features:

- Supports yescrypt ($y$) hashes
- Supports gost-yescrypt ($gy$) hashes
- Multithreaded CPU hash cracking
- OpenCL GPU acceleration
- Multi-GPU support
- Automatic GPU detection and CPU fallback
- Configurable GPU selection
- Automatic or manual GPU batch sizing
- GPU self-testing
- Configurable CPU thread count
- Configurable status update interval
- Wordlist input from file or stdin
- Output to file or stdout
- Hash:plain output format
- Wordlist progress and estimated completion time
- Linux and Windows support

### Usage Examples:

| Usage | Command Line |
|---|---|
| Crack hashes using a wordlist and save founds to a file | `./yescrypt_crack.bin -h hashes.txt -w wordlist.txt -o found.txt` |
| Use all available GPUs | `./yescrypt_crack.bin -h hashes.txt -w wordlist.txt -gpu` |
| Use GPUs 0 and 1 | `./yescrypt_crack.bin -h hashes.txt -w wordlist.txt -gpu 0,1` |
| Use GPUs 0 and 1 with a batch size of 1280 and status updates every 10 seconds | `./yescrypt_crack.bin -h hashes.txt -w wordlist.txt -gpu 0,1 -b 1280 -s 10` |
| Use 16 CPU threads and status updates every 10 seconds | `./yescrypt_crack.bin -h hashes.txt -w wordlist.txt -cpu -t 16 -s 10` |
| Pipe a wordlist into yescrypt_crack | `cat wordlist \| ./yescrypt_crack.bin -h hashes.txt` |
| List available OpenCL GPUs | `./yescrypt_crack.bin -gpu list` |

For backwards compatibility, explicitly specifying `-t` also selects CPU mode.

### Supported Options:

| Flag | Description |
|---|---|
| -h | Input yescrypt / gost-yescrypt hash file (required for cracking) |
| -w | Input wordlist (defaults to stdin when omitted) |
| -o | Output file (defaults to stdout when omitted) |
| -t | Number of CPU threads (defaults to all available CPU threads; selects CPU mode when explicitly specified) |
| -s | Status update interval in seconds (default: 60) |
| -gpu | GPU selection: `all`, `0`, `0,1`, etc., or `list` (defaults to all GPUs; omit the value to use all GPUs) |
| -cpu | Force CPU mode |
| -b | GPU batch size (default: 0, automatic) |
| -version | Displays version information |
| -help | Displays help menu |

The `-cpu` and `-gpu` flags cannot be used together. The `-t` flag selects CPU mode and cannot be combined with `-gpu`. The `-b` flag is only valid in GPU mode.

### Example hash:plain:

```text
$y$j9T$ss392e/1r/sS364AbKyZU1$Z6lrn5PE2YqIDbgeH590BnPC5fP8BFrkRgOhvo8WKVC:yescrypt_crack
$gy$j9T$pFEYYB6sbVC37XBX.uMqK/$xY/CaU3ESVzvfR9YErup5kUn2FiHSOoqgAx1zUA99u1:yescrypt_crack
```

### Benchmarks:

#### Debian 13 - 2x RTX 4090

```text
./yescrypt_crack.bin -h hash.txt -w wordlist.txt
 --------------------------------------------------
|            Cyclone's Yescrypt Cracker            |
| https://github.com/cyclone-github/yescrypt_crack |
 --------------------------------------------------

Hash file:      hash.txt
Total Hashes:   26
CPU Threads:    56
Wordlist:       wordlist.txt
Backend:        auto
GPU selection:  all
GPU batch:      1280
2026/08/20 11:54:25 Counting wordlist lines...
2026/08/20 11:54:25 Tuning GPU...
2026/08/20 11:54:26 OpenCL GPU 0: NVIDIA GeForce RTX 4090, 23.5 GiB VRAM, batch cap 1280, self-test passed
2026/08/20 11:54:26 OpenCL GPU 1: NVIDIA GeForce RTX 4090, 23.5 GiB VRAM, batch cap 1280, self-test passed
2026/08/20 11:54:26 Working...
2026/08/20 11:55:26 Cracked: 0/26  7338.51 H/s	01m:00s/--
2026/08/20 11:56:26 Cracked: 0/26  7391.90 H/s	02m:00s/--
2026/08/20 11:57:26 Cracked: 0/26  7416.85 H/s	03m/1d:17h:06m
2026/08/20 11:58:26 Cracked: 0/26  7434.64 H/s	04m/1d:20h:21m
2026/08/20 11:59:26 Cracked: 0/26  7441.04 H/s	05m/1d:13h:26m
```

### Platform Testing:

#### Windows 11 - 1x RTX 4060 (GPU)

```text
PS C:\Users\cyclone> yescrypt_crack.exe -h hash.txt -w wordlist.txt
 --------------------------------------------------
|            Cyclone's Yescrypt Cracker            |
| https://github.com/cyclone-github/yescrypt_crack |
 --------------------------------------------------

Hash file:      hash.txt
Total Hashes:   1
CPU Threads:    12
Wordlist:       wordlist.txt
Backend:        GPU
GPU selection:  all
GPU batch:      416
2026/08/26 15:22:03 Counting wordlist lines...
2026/08/26 15:22:03 Tuning GPU...
2026/08/26 15:22:03 OpenCL GPU 0: NVIDIA GeForce RTX 4060, 8.0 GiB VRAM, batch cap 416, self-test passed
2026/08/26 15:22:03 Working...
$y$j9T$ss392e/1r/sS364AbKyZU1$Z6lrn5PE2YqIDbgeH590BnPC5fP8BFrkRgOhvo8WKVC:yescrypt_crack
2026/08/26 15:22:04 Cracked: 1/1 3.00 h/s 00m/--
2026/08/26 15:22:04 Finished
```

#### Windows 11 - Ryzen 5 5500 (CPU)

```text
PS C:\Users\cyclone> yescrypt_crack.exe -h hash.txt -w wordlist.txt -cpu
 --------------------------------------------------
|            Cyclone's Yescrypt Cracker            |
| https://github.com/cyclone-github/yescrypt_crack |
 --------------------------------------------------

Hash file:      hash.txt
Total Hashes:   1
CPU Threads:    12
Wordlist:       wordlist.txt
Backend:        CPU
2026/08/26 15:22:49 Counting wordlist lines...
2026/08/26 15:22:49 Working...
$y$j9T$ss392e/1r/sS364AbKyZU1$Z6lrn5PE2YqIDbgeH590BnPC5fP8BFrkRgOhvo8WKVC:yescrypt_crack
2026/08/26 15:22:49 Cracked: 1/1 50.33 h/s 00m/00m
2026/08/26 15:22:49 Finished
```

The Windows examples demonstrate successful GPU and CPU operation rather than sustained performance benchmarks.

### Compile from source:

Requirements:

- Git
- Go (see [go.mod](go.mod) for the current minimum Go version)
- C compiler (required for Linux OpenCL GPU builds)
- Compatible GPU drivers and OpenCL runtime (required for GPU acceleration)

Clone the repository:

```bash
git clone https://github.com/cyclone-github/yescrypt_crack.git
cd yescrypt_crack
```

Compile for Linux with CPU and OpenCL GPU support:

```bash
CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o yescrypt_crack.bin .
```

Compile for Linux with CPU-only support:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o yescrypt_crack.bin .
```

Compile for Windows with CPU and OpenCL GPU support (from Windows):

```powershell
go build -trimpath -ldflags="-s -w" -o yescrypt_crack.exe .
```

To compile and install yescrypt_crack to `$GOBIN` or `$GOPATH/bin` on Linux with OpenCL GPU support:

```bash
CGO_ENABLED=1 go install -trimpath -ldflags="-s -w" .
```

Compile from source code how-to:

- https://github.com/cyclone-github/scripts/blob/main/intro_to_go.txt

### Changelog:

- https://github.com/cyclone-github/yescrypt_crack/blob/main/CHANGELOG.md

### Related Projects:

- [hashgen](https://github.com/cyclone-github/hashgen) - High-performance hash generator with yescrypt and gost-yescrypt support
- [argon_cracker](https://github.com/cyclone-github/argon_cracker) - Argon2id hash cracker
- [spider](https://github.com/cyclone-github/spider) - Web crawler and local wordlist processor
- [pcfg-go](https://github.com/cyclone-github/pcfg-go) - High-performance PCFG password generator and trainer written in pure Go
- [wordlist](https://github.com/cyclone-github/wordlist) - Collection of password recovery wordlists
- [rules](https://github.com/cyclone-github/rules) - Collection of password cracking rules

### Credits:

- `yescrypt_crack` was written by cyclone in Go.
- The yescrypt algorithm was designed by Solar Designer: https://www.openwall.com/yescrypt/
- The CPU yescrypt implementation in `yescrypt_cpu.go` is adapted from `openwall/yescrypt-go`: https://github.com/openwall/yescrypt-go
- The GPU implementation in `yescrypt.cl` is adapted from hashcat's yescrypt OpenCL implementation: https://github.com/hashcat/hashcat/blob/master/OpenCL/inc_hash_yescrypt.cl
- Streebog-256 is provided by `github.com/tarantool/go-gostcrypto/streebog`.
- See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for upstream copyright notices and license terms.

### License:

GNU General Public License v2.0.

See [LICENSE](LICENSE) for licensing information.

If you found yescrypt_crack to be helpful, please consider giving this repository a star!
