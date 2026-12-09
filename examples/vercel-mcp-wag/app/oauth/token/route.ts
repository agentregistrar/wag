import { getDefaultHandlers } from "../../../lib/wag-server";

export const dynamic = "force-dynamic";

export function POST(req: Request) {
  return getDefaultHandlers().handleTokenEndpoint(req);
}
