# envs: registry rules

> Package: `@modootoday/envs`, public repository `modootoday/envs`.
> Scope: the template registry under `registry/`, its published copies under
> `docs/`, and the guards in `__tests__/registry*.test.ts`.
> Reasons and worked cases for every rule below: `CONTRIBUTING.md`. Read it
> before adding or changing a template.

A template says what a provider's credentials are called, which of them may be
published, and where to get them. Publishing the wrong one cannot be undone.

## Sensitivity

`config` is a permission to ship the value to a browser: `envs build` bakes it
into a bundle without asking.

- Silence resolves to `secret`.
- A `config` names its ground: the provider's quoted statement that the key is
  public, or the provider's own integration needing it in the browser.
- Half of an authenticating pair stays `secret`; an identifier that
  authenticates nothing on its own does not.
- A composite value is as sensitive as the worst part inside it.
- One value used on both sides is exposed for both: no browser spelling.
- An allowlist or restriction is not publicness.
- `__tests__/registry-sensitivity.test.ts` lists the whole `config` set by
  name. A public credential called a token gets a named exception with the
  provider's sentence; never loosen the name check.

## Patterns

- Only where the provider documents the shape; a prefix seen only in examples
  is not one.
- Two current forms: declare neither.
- Check no more than the documentation states.
- A provider that asks not to be pattern matched is not.

## Names

- Say "the name is convention" when the provider documents the credential but
  not a variable for it.
- No variable for a value the provider never reads from the environment.

## Providers without a template

Skip, do not fill, when the variable name is the user's choice, the provider
documents only a header, a flag or connection parameters, or the product is
gone. Name every skipped provider and its reason in the commit that adds the
batch; the standing list is in `CONTRIBUTING.md`.

## Data and guards

- Namespaces, obtain allowlists and the reserved list are data in
  `registry/namespaces.json`, published to `docs/v1/namespaces.json`; a new
  provider never needs a CLI release. Key syntax and schema limits stay in code.
- Test the registry against something other than the code that reads it.
