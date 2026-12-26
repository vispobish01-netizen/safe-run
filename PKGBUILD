pkgname=safe-run
pkgver=0.1.0
pkgrel=1
pkgdesc="Zero-config rootless Linux sandbox with instant behavioral diff and rollback for AI agents and scripts"
arch=('x86_64' 'aarch64')
url="https://github.com/vispobish01-netizen/safe-run"
license=('MIT')
depends=('gcc-libs')
makedepends=('cargo')

build() {
  export RUSTUP_TOOLCHAIN=stable
  export CARGO_TARGET_DIR=target
  cargo build --frozen --release
}

check() {
  export RUSTUP_TOOLCHAIN=stable
  cargo test --frozen -- --test-threads=1
}

package() {
  install -Dm0755 "target/release/$pkgname" "$pkgdir/usr/bin/$pkgname"
  install -Dm0644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}
