import { normalize as formatName } from "./format";

export class EntryPoint {
  static readonly prefix = "fixture";

  render(name: string): string {
    return formatName(name);
  }
}
