// SPDX-License-Identifier: Apache-2.0
// Stands in for the CLI errors module that variableSubstitution.ts imports.
export class ContainerError extends Error {
  constructor(o: { description: string }) {
    super(o.description);
  }
}
