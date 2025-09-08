defmodule DistGuard.MixProject do
  use Mix.Project

  @version "0.0.1"
  @source_url "https://github.com/nortosem/dist-guard"
  def project do
    [
      app: :dist_guard,
      version: @version,
      elixir: "~> 1.18",
      description:
        "A toolkit for securing Elixir/Erlang distribution. It uses a private CA and Mix tasks to automatically configure secure, TLS-based communication for single nodes and distributed clusters.",
      start_permanent: Mix.env() == :prod,
      package: package(),
      deps: deps(),
      docs: [
        main: "readme",
        source_url: @source_url,
        source_ref: "v#(@version)",
        extras: ["README.md"]
      ]
    ]
  end

  def application do
    [
      extra_applications: [:logger]
    ]
  end

  defp deps do
    [
      {:ex_doc, "~> 0.38.3", only: :dev, runtime: false},
      {:x509, "~> 0.9.2", optional: true}
    ]
  end

  defp package do
    [
      name: :dist_guard,
      files: ~w(lib priv mix.exs README.md LICENSE CHANGELOG.md),
      maintainers: ["mesotron_dev"],
      licenses: ["Apache-2.0"],
      links: %{"GitHub" => @source_url}
    ]
  end
end
