import { getDefaultHandlers } from "../../../lib/wag-server";

export const dynamic = "force-dynamic";

export function GET(req: Request) {
  return getDefaultHandlers().handleAuthorizationServerMetadata(req);
}

export function OPTIONS() {
  return getDefaultHandlers().handleCorsOptions();
}
