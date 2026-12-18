//! The built-in profiles, as data. Each rule cites the reference at its pin in
//! docs/layouts/profiles.md; the precedence cases live in tests/layouts/profiles.

use crate::dialect::Dialect;
use crate::expand::Expansion;
use crate::finding::FindingCode;

use super::model::{
    Accept, Cond, Exposure, Fallback, FileRule, ItemForm, ListParam, Merge, Missing, Param,
    Profile, Rank, Reference, Refusal, Signal, Source, Stage, Switch, Target, Unit,
};

const PARAM: Param<'static> = Param {
    name: "",
    env: &[],
    env_values: &[],
    env_fold_case: false,
    env_aliases: &[],
    fallback: Fallback::Unset,
};

const LIST: ListParam<'static> = ListParam {
    name: "",
    env: &[],
    split: None,
    fallback: &[],
    assumed: false,
    forbidden: &[],
};

const TARGET: Target<'static> = Target {
    name: "env",
    base: None,
    stages: &[],
    accept: Accept::File,
    require_any: false,
    expansion_param: None,
    merge: Switch::Fixed(Merge::Last),
    process: Switch::Fixed(Rank::Above),
    process_from: 0,
    process_keys: Cond::Never,
    unit: Unit::PerFile,
    lookup: &[Source::Process],
    above: &[],
    below: &[],
    exposure: None,
    keep_only: None,
    keys_only: false,
    all_or_nothing: false,
};

const fn file(path: &'static str, dialect: Dialect, expansion: Expansion) -> FileRule<'static> {
    FileRule {
        path,
        when: Cond::Always,
        dialect,
        expansion,
    }
}

const fn file_if(
    path: &'static str,
    when: Cond<'static>,
    dialect: Dialect,
    expansion: Expansion,
) -> FileRule<'static> {
    FileRule {
        path,
        when,
        dialect,
        expansion,
    }
}

const fn param(name: &'static str, fallback: Fallback<'static>) -> Param<'static> {
    Param {
        name,
        fallback,
        ..PARAM
    }
}

const fn reference(
    tool: &'static str,
    version: &'static str,
    published: &'static str,
) -> Reference<'static> {
    Reference {
        tool,
        version,
        published,
    }
}

const D16: Dialect = Dialect::Dotenv16;
const NONE: Expansion = Expansion::None;
const EXP13: Expansion = Expansion::DotenvExpand13;

pub const DOTENV: Profile<'static> = Profile {
    name: "dotenv",
    reference: reference("dotenv", "18.0.10", "2026-11-09"),
    params: &[
        Param {
            name: "override",
            env: &["DOTENV_OVERRIDE", "DOTENV_CONFIG_OVERRIDE"],
            ..PARAM
        },
        param("expand", Fallback::Value("none")),
        param("cwd", Fallback::Value("")),
    ],
    lists: &[ListParam {
        name: "path",
        env: &["DOTENV_PATH", "DOTENV_CONFIG_PATH"],
        fallback: &[".env"],
        ..LIST
    }],
    detect: &[Signal::Package("dotenv")],
    refuse: &[],
    targets: &[Target {
        base: Some("cwd"),
        stages: &[Stage::List {
            when: Cond::Always,
            base: None,
            list: "path",
            form: ItemForm::Path,
            dialect: D16,
            expansion: NONE,
            missing: Missing::Warn,
        }],
        expansion_param: Some("expand"),
        merge: Switch::By {
            param: "override",
            on: Merge::Last,
            off: Merge::First,
        },
        process: Switch::By {
            param: "override",
            on: Rank::Below,
            off: Rank::Above,
        },
        unit: Unit::Merged,
        ..TARGET
    }],
};

const FLOW_FILES: &[FileRule<'static>] = &[
    file(".env.defaults", D16, NONE),
    file(".env", D16, NONE),
    file_if(".env.local", Cond::Not("node_env", "test"), D16, NONE),
    file_if(".env.{node_env}", Cond::Set("node_env"), D16, NONE),
    file_if(".env.{node_env}.local", Cond::Set("node_env"), D16, NONE),
];

pub const FLOW_PATTERN: &str = ".env[.node_env][.local]";

pub const DOTENV_FLOW: Profile<'static> = Profile {
    name: "dotenv-flow",
    reference: reference("dotenv-flow", "4.1.0", "2023-12-26"),
    params: &[
        Param {
            name: "default_node_env",
            env: &["DEFAULT_NODE_ENV"],
            ..PARAM
        },
        Param {
            name: "node_env",
            env: &["NODE_ENV"],
            fallback: Fallback::Param("default_node_env"),
            ..PARAM
        },
        Param {
            name: "path",
            env: &["DOTENV_FLOW_PATH"],
            fallback: Fallback::Value(""),
            ..PARAM
        },
        Param {
            name: "pattern",
            env: &["DOTENV_FLOW_PATTERN"],
            fallback: Fallback::Value(FLOW_PATTERN),
            ..PARAM
        },
    ],
    lists: &[ListParam {
        name: "files",
        ..LIST
    }],
    detect: &[
        Signal::Package("dotenv-flow"),
        Signal::Path(".env.defaults"),
    ],
    refuse: &[Refusal {
        when: Cond::Not("pattern", FLOW_PATTERN),
        code: FindingCode::Unconfirmed,
        param: "pattern",
    }],
    targets: &[Target {
        base: Some("path"),
        stages: &[
            Stage::List {
                when: Cond::Listed("files"),
                base: None,
                list: "files",
                form: ItemForm::Path,
                dialect: D16,
                expansion: NONE,
                missing: Missing::Skip,
            },
            Stage::Files {
                when: Cond::Unlisted("files"),
                base: None,
                files: FLOW_FILES,
                missing: Missing::Skip,
                pending: false,
            },
        ],
        accept: Accept::Any,
        require_any: true,
        ..TARGET
    }],
};

const VITE_FILES: &[FileRule<'static>] = &[
    file(".env", Dialect::NodeParseEnv, EXP13),
    file(".env.local", Dialect::NodeParseEnv, EXP13),
    file(".env.{mode}", Dialect::NodeParseEnv, EXP13),
    file(".env.{mode}.local", Dialect::NodeParseEnv, EXP13),
];

pub const VITE: Profile<'static> = Profile {
    name: "vite",
    reference: reference("vite", "8.4.1", "2026-12-02"),
    params: &[
        param("command", Fallback::Value("serve")),
        param(
            "mode",
            Fallback::Map {
                param: "command",
                cases: &[("build", "production")],
                otherwise: "development",
            },
        ),
        param("env_dir", Fallback::Value("")),
    ],
    lists: &[ListParam {
        name: "env_prefix",
        fallback: &["VITE_"],
        assumed: true,
        forbidden: &[""],
        ..LIST
    }],
    detect: &[
        Signal::Path("vite.config.js"),
        Signal::Path("vite.config.mjs"),
        Signal::Path("vite.config.ts"),
        Signal::Path("vite.config.cjs"),
        Signal::Path("vite.config.mts"),
        Signal::Path("vite.config.cts"),
        Signal::Package("vite"),
    ],
    refuse: &[Refusal {
        when: Cond::Is("mode", "local"),
        code: FindingCode::ForbiddenParameter,
        param: "mode",
    }],
    targets: &[Target {
        base: Some("env_dir"),
        stages: &[Stage::Files {
            when: Cond::Not("env_dir", "false"),
            base: None,
            files: VITE_FILES,
            missing: Missing::Skip,
            pending: false,
        }],
        accept: Accept::FileOrFifo,
        process: Switch::Fixed(Rank::AboveIfNonEmpty),
        unit: Unit::Merged,
        exposure: Some(Exposure {
            prefixes: "env_prefix",
            tag: "client",
            process_overlay: true,
        }),
        ..TARGET
    }],
};

const NEXT_FILES: &[FileRule<'static>] = &[
    file(".env.{mode}.local", D16, Expansion::DotenvExpand10),
    file_if(
        ".env.local",
        Cond::Not("mode", "test"),
        D16,
        Expansion::DotenvExpand10,
    ),
    file(".env.{mode}", D16, Expansion::DotenvExpand10),
    file(".env", D16, Expansion::DotenvExpand10),
];

pub const NEXTJS: Profile<'static> = Profile {
    name: "nextjs",
    reference: reference("next", "16.5.0", "2026-12-02"),
    params: &[
        param("command", Fallback::Unset),
        Param {
            name: "mode",
            env: &["NODE_ENV"],
            env_values: &["test"],
            fallback: Fallback::Map {
                param: "command",
                cases: &[("dev", "development")],
                otherwise: "production",
            },
            ..PARAM
        },
        param("dir", Fallback::Value("")),
    ],
    lists: &[ListParam {
        name: "public_prefix",
        fallback: &["NEXT_PUBLIC_"],
        ..LIST
    }],
    detect: &[
        Signal::Path("next.config.js"),
        Signal::Path("next.config.mjs"),
        Signal::Path("next.config.ts"),
        Signal::Path("next.config.mts"),
        Signal::Package("next"),
    ],
    refuse: &[],
    targets: &[Target {
        base: Some("dir"),
        stages: &[Stage::Files {
            when: Cond::Always,
            base: None,
            files: NEXT_FILES,
            missing: Missing::Skip,
            pending: false,
        }],
        accept: Accept::FileOrFifo,
        merge: Switch::Fixed(Merge::First),
        exposure: Some(Exposure {
            prefixes: "public_prefix",
            tag: "client",
            process_overlay: false,
        }),
        ..TARGET
    }],
};

const IMPLICIT_ENV: Cond<'static> =
    Cond::All(&[Cond::Unlisted("env_files"), Cond::False("disable_env_file")]);

pub const COMPOSE: Profile<'static> = Profile {
    name: "compose",
    reference: reference("docker compose", "5.8.1", "2026-11-27"),
    params: &[
        param("workdir", Fallback::Value("")),
        param("cwd", Fallback::Param("workdir")),
        param("compose_dir", Fallback::Param("workdir")),
        Param {
            name: "disable_env_file",
            env: &["COMPOSE_DISABLE_ENV_FILE"],
            ..PARAM
        },
    ],
    lists: &[ListParam {
        name: "env_files",
        env: &["COMPOSE_ENV_FILES"],
        split: Some(','),
        ..LIST
    }],
    detect: &[
        Signal::Path("compose.yaml"),
        Signal::Path("compose.yml"),
        Signal::Path("docker-compose.yml"),
        Signal::Path("docker-compose.yaml"),
    ],
    refuse: &[],
    targets: &[
        Target {
            name: "project",
            base: Some("workdir"),
            stages: &[
                Stage::List {
                    when: Cond::Listed("env_files"),
                    base: Some("cwd"),
                    list: "env_files",
                    form: ItemForm::Path,
                    dialect: Dialect::Compose,
                    expansion: Expansion::Compose,
                    missing: Missing::Fail,
                },
                Stage::Files {
                    when: IMPLICIT_ENV,
                    base: None,
                    files: &[file(".env", Dialect::Compose, Expansion::Compose)],
                    missing: Missing::Skip,
                    pending: false,
                },
                Stage::Files {
                    when: IMPLICIT_ENV,
                    base: Some("cwd"),
                    files: &[file(".env", Dialect::Compose, Expansion::Compose)],
                    missing: Missing::Skip,
                    pending: true,
                },
            ],
            ..TARGET
        },
        Target {
            name: "service",
            base: Some("compose_dir"),
            stages: &[Stage::List {
                when: Cond::Always,
                base: None,
                list: "env_file",
                form: ItemForm::Path,
                dialect: Dialect::Compose,
                expansion: Expansion::Compose,
                missing: Missing::Fail,
            }],
            process: Switch::Fixed(Rank::Ignored),
            lookup: &[
                Source::Process,
                Source::Target("project"),
                Source::Overlay("environment"),
            ],
            above: &["environment"],
            ..TARGET
        },
    ],
};

const WRANGLER_DOTENV: Cond<'static> =
    Cond::All(&[Cond::Unlisted("env_files"), Cond::True("load_dotenv")]);

const WRANGLER_DOTENV_FILES: &[FileRule<'static>] = &[
    file(".env", D16, EXP13),
    file(".env.local", D16, EXP13),
    file_if(".env.{env}", Cond::Set("env"), D16, EXP13),
    file_if(".env.{env}.local", Cond::Set("env"), D16, EXP13),
];

pub const WRANGLER: Profile<'static> = Profile {
    name: "wrangler",
    reference: reference("wrangler", "4.171.0", "2026-12-03"),
    params: &[
        param("env", Fallback::Unset),
        Param {
            name: "load_dotenv",
            env: &["CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV"],
            fallback: Fallback::Value("true"),
            ..PARAM
        },
        Param {
            name: "include_process",
            env: &["CLOUDFLARE_INCLUDE_PROCESS_ENV"],
            fallback: Fallback::Value("false"),
            ..PARAM
        },
        param("config_dir", Fallback::Value("")),
        param("cwd", Fallback::Value("")),
    ],
    lists: &[
        ListParam {
            name: "env_files",
            ..LIST
        },
        ListParam {
            name: "secrets_required",
            ..LIST
        },
    ],
    detect: &[
        Signal::Path("wrangler.json"),
        Signal::Path("wrangler.jsonc"),
        Signal::Path("wrangler.toml"),
        Signal::Prefix(".dev.vars"),
    ],
    refuse: &[],
    targets: &[
        Target {
            name: "worker-vars",
            base: Some("config_dir"),
            stages: &[
                Stage::FirstExisting {
                    when: Cond::Unlisted("env_files"),
                    files: &[
                        file_if(".dev.vars.{env}", Cond::Set("env"), D16, NONE),
                        file(".dev.vars", D16, NONE),
                    ],
                },
                Stage::List {
                    when: Cond::All(&[Cond::Listed("env_files"), Cond::True("load_dotenv")]),
                    base: None,
                    list: "env_files",
                    form: ItemForm::Path,
                    dialect: D16,
                    expansion: EXP13,
                    missing: Missing::Skip,
                },
                Stage::Fallback {
                    when: WRANGLER_DOTENV,
                    files: WRANGLER_DOTENV_FILES,
                },
            ],
            process: Switch::By {
                param: "include_process",
                on: Rank::AboveIfNonEmpty,
                off: Rank::Ignored,
            },
            process_from: 1,
            process_keys: Cond::True("include_process"),
            unit: Unit::Merged,
            lookup: &[Source::ProcessIf("include_process")],
            below: &[Source::Overlay("vars")],
            keep_only: Some("secrets_required"),
            ..TARGET
        },
        Target {
            name: "cli-process",
            base: Some("cwd"),
            stages: &[
                Stage::List {
                    when: Cond::Listed("env_files"),
                    base: None,
                    list: "env_files",
                    form: ItemForm::Path,
                    dialect: D16,
                    expansion: EXP13,
                    missing: Missing::Skip,
                },
                Stage::Files {
                    when: Cond::Unlisted("env_files"),
                    base: None,
                    files: WRANGLER_DOTENV_FILES,
                    missing: Missing::Skip,
                    pending: false,
                },
            ],
            process: Switch::Fixed(Rank::AboveIfNonEmpty),
            process_keys: Cond::Always,
            unit: Unit::Merged,
            ..TARGET
        },
    ],
};

pub const ENVS_SCOPES: Profile<'static> = Profile {
    name: "envs-scopes",
    reference: reference("@modootoday/envs-config", "0.13.3", "2026-11-23"),
    params: &[
        Param {
            name: "environment",
            env: &["NODE_ENV"],
            env_values: &["production", "staging", "development", "dev"],
            env_fold_case: true,
            env_aliases: &[("dev", "development")],
            ..PARAM
        },
        param("override", Fallback::Unset),
        param("include_root_env", Fallback::Value("true")),
        param("exclude_local", Fallback::Unset),
    ],
    lists: &[ListParam {
        name: "domains",
        ..LIST
    }],
    detect: &[
        Signal::Path(".env.d"),
        Signal::Path("envs.domains.toml"),
        Signal::Path("envs.config.toml"),
        Signal::Path("envs.config.json"),
        Signal::Path("envs.config.js"),
        Signal::Path("envs.config.ts"),
    ],
    refuse: &[],
    targets: &[Target {
        stages: &[Stage::Scopes {
            dialect: Dialect::Envs0,
        }],
        merge: Switch::By {
            param: "override",
            on: Merge::Last,
            off: Merge::First,
        },
        process: Switch::By {
            param: "override",
            on: Rank::Below,
            off: Rank::Above,
        },
        lookup: &[],
        all_or_nothing: true,
        ..TARGET
    }],
};

pub const DIRENV: Profile<'static> = Profile {
    name: "direnv",
    reference: reference("direnv", "2.38.2", "2026-10-10"),
    params: &[
        param("cwd", Fallback::Value("")),
        param("load_dotenv", Fallback::Unset),
    ],
    lists: &[],
    detect: &[Signal::Path(".envrc")],
    refuse: &[],
    targets: &[Target {
        stages: &[Stage::Script {
            names: &[
                file(".envrc", Dialect::EnvrcLiteral, NONE),
                file_if(
                    ".env",
                    Cond::True("load_dotenv"),
                    Dialect::DirenvDotenv,
                    Expansion::Direnv,
                ),
            ],
            include_dialect: Dialect::DirenvDotenv,
            include_expansion: Expansion::Direnv,
        }],
        process: Switch::Fixed(Rank::Below),
        ..TARGET
    }],
};

pub const SYSTEMD: Profile<'static> = Profile {
    name: "systemd",
    reference: reference("systemd", "262.2", "2026-11-05"),
    params: &[],
    lists: &[ListParam {
        name: "environment_file",
        ..LIST
    }],
    detect: &[Signal::Suffix(".service")],
    refuse: &[],
    targets: &[Target {
        name: "service",
        stages: &[Stage::List {
            when: Cond::Always,
            base: None,
            list: "environment_file",
            form: ItemForm::Systemd,
            dialect: Dialect::Systemd,
            expansion: NONE,
            missing: Missing::Fail,
        }],
        process: Switch::Fixed(Rank::Below),
        lookup: &[],
        below: &[Source::Overlay("environment")],
        ..TARGET
    }],
};

const DEVCONTAINER_FILES: &[&str] = &[".devcontainer/devcontainer.json", ".devcontainer.json"];

pub const DEVCONTAINER: Profile<'static> = Profile {
    name: "devcontainer",
    reference: reference("@devcontainers/cli", "0.91.0", "2026-11-20"),
    params: &[param("config", Fallback::Unset)],
    lists: &[],
    detect: &[
        Signal::Path(".devcontainer/devcontainer.json"),
        Signal::Path(".devcontainer.json"),
        Signal::Nested(".devcontainer", "devcontainer.json"),
    ],
    refuse: &[],
    targets: &[
        Target {
            name: "container",
            stages: &[Stage::Config {
                files: DEVCONTAINER_FILES,
                scope: "containerEnv",
                dialect: Dialect::DevcontainerJson,
                expansion: Expansion::Devcontainer,
            }],
            process: Switch::Fixed(Rank::Ignored),
            below: &[Source::Overlay("metadata")],
            ..TARGET
        },
        Target {
            name: "remote",
            stages: &[Stage::Config {
                files: DEVCONTAINER_FILES,
                scope: "remoteEnv",
                dialect: Dialect::DevcontainerJson,
                expansion: Expansion::Devcontainer,
            }],
            process: Switch::Fixed(Rank::Ignored),
            below: &[Source::Target("container")],
            ..TARGET
        },
    ],
};

pub const EXAMPLE: Profile<'static> = Profile {
    name: "example",
    reference: reference("dotenv-safe", "9.1.0", "2024-02-26"),
    params: &[param("file", Fallback::Value(".env.example"))],
    lists: &[],
    detect: &[
        Signal::Path(".env.example"),
        Signal::Path(".env.sample"),
        Signal::Path(".env.template"),
        Signal::Path(".env.dist"),
    ],
    refuse: &[],
    targets: &[Target {
        name: "declarations",
        stages: &[Stage::Files {
            when: Cond::Always,
            base: None,
            files: &[file("{file}", D16, NONE)],
            missing: Missing::Fail,
            pending: false,
        }],
        process: Switch::Fixed(Rank::Ignored),
        lookup: &[],
        keys_only: true,
        ..TARGET
    }],
};

/// Every built-in profile, in the order detection reports them.
pub static BUILTIN: [Profile<'static>; 11] = [
    DOTENV,
    DOTENV_FLOW,
    VITE,
    NEXTJS,
    COMPOSE,
    WRANGLER,
    ENVS_SCOPES,
    DIRENV,
    SYSTEMD,
    DEVCONTAINER,
    EXAMPLE,
];
