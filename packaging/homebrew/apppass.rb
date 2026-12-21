class Apppass < Formula
  desc "Generate secure passwords for your applications."
  homepage "https://github.com/stescobedo92/apppass"
  url "https://github.com/stescobedo92/apppass/archive/refs/tags/v2.0.0.tar.gz"
  sha256 "a23eac65158e4a6447ab09202adc43c7a5a6656b024fd3ded672fd24628b09bf"
  license "GPL-3.0-only"

  depends_on "rust" => :build

  option "without-tui", "Build without TUI support"
  option "without-console", "Build without CLI console support"

  def install
    args = []
    if build.without? "tui"
      args << "--no-default-features" << "--features" << "console"
    elsif build.without? "console"
      args << "--no-default-features" << "--features" << "tui"
    end

    system "cargo", "install", *std_cargo_args, *args
  end

  test do
    system "#{bin}/apppass", "--version"
  end
end
