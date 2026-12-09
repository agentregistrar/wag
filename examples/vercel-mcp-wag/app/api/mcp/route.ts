import { getDefaultHandlers } from "../../../lib/wag-server";

export const dynamic = "force-dynamic";

export function GET(req: Request) {
  return getDefaultHandlers().handleMcp(req);
}

export function POST(req: Request) {
  return getDefaultHandlers().handleMcp(req);
}

export function DELETE(req: Request) {
  return getDefaultHandlers().handleMcp(req);
}
