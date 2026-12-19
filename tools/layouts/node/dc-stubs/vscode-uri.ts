// SPDX-License-Identifier: Apache-2.0
// Stands in for the vscode-uri package; the harness never passes a config file URI.
export const URI = { isUri: (_v: unknown): boolean => false };
