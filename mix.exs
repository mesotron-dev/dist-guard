defmodule DistGuard.MixProject do
  use Mix.Project

  @version "0.1.0"
  @source_url "https://github.com/mesotron-dev/dist-guard"
  @description """
  BEAM distribution lockdown and mix release hardening for standalone \
  Elixir 1.20+ and Erlang/OTP 27-29 nodes, with fail-closed boot guards and JSON posture auditing.\
  """

  if String.to_integer(System.otp_release()) < 27 do
    Mix.raise("DistGuard requires Erlang/OTP 27 or newer (found OTP #{System.otp_release()})")
  end

  def project do
    [
      app: :dist_guard,
      version: @version,
      elixir: "~> 1.20",
      start_permanent: Mix.env() == :prod,
      description: @description,
      package: package(),
      docs: docs(),
      aliases: aliases(),
      test_coverage: [tool: ExCoveralls],
      dialyzer: [
        flags: [:error_handling, :missing_return, :unmatched_returns],
        plt_add_apps: [:crypto, :mix]
      ],
      deps: deps()
    ]
  end

  def application do
    [
      extra_applications: [:crypto],
      mod: {DistGuard.Application, []}
    ]
  end

  def cli do
    [
      preferred_envs: [
        ci: :test,
        coveralls: :test,
        "coveralls.detail": :test,
        "coveralls.html": :test,
        "cover.html": :test
      ]
    ]
  end

  def aliases do
    [
      "cover.html": "coveralls.html --open",
      ci: [
        "compile --warnings-as-errors",
        "xref graph --label compile-connected --fail-above 0",
        "format --check-formatted",
        "credo --strict",
        "coveralls",
        "dialyzer"
      ]
    ]
  end

  defp package do
    [
      name: "dist_guard",
      licenses: ["Apache-2.0"],
      files: [
        "lib",
        "mix.exs",
        "README.md",
        "LICENSE",
        "NOTICE",
        "CHANGELOG.md",
        "SECURITY.md",
        ".formatter.exs"
      ],
      links: %{
        "Changelog" => "#{@source_url}/blob/v#{@version}/CHANGELOG.md",
        "GitHub" => @source_url
      }
    ]
  end

  defp docs do
    [
      main: "DistGuard",
      source_ref: "v#{@version}",
      source_url: @source_url,
      extras: ["README.md", "CHANGELOG.md", "SECURITY.md"],
      groups_for_modules: [
        "Core Policy & Enforcement": [
          DistGuard,
          DistGuard.Policy,
          DistGuard.Audit,
          DistGuard.Runtime
        ],
        "Credentials & Digests": [
          DistGuard.Cookie,
          DistGuard.Digest
        ],
        "Release & Boot Hardening": [
          DistGuard.Release,
          DistGuard.ConfigProvider
        ],
        Exceptions: [
          DistGuard.Error
        ]
      ]
    ]
  end

  defp deps do
    [
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev, :test], runtime: false},
      {:ex_doc, "~> 0.40", only: :dev, runtime: false},
      {:excoveralls, "~> 0.18", only: :test, runtime: false}
    ]
  end
end
