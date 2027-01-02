import { WorkerEntrypoint } from 'cloudflare:workers';
import {
  createBoundRoomBroker,
  createCapBrokerRegistry,
  createLinearCapability,
  runInCfLoaderRoom,
} from '../../runtime/zero-ambient-loader.mjs';

const capRegistry = createCapBrokerRegistry();

export class CapBrokerEntrypoint extends WorkerEntrypoint {
  async invoke(capName, arg) {
    return capRegistry.invoke({
      roomId: this.ctx?.props?.roomId,
      token: this.ctx?.props?.token,
      capName,
      arg,
    });
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (request.method !== 'POST') {
      return Response.json({ ok: true, activeRooms: capRegistry.activeRoomCount() });
    }

    const body = await request.json();
    const makeCapBrokerStub = ({ roomId, token }) =>
      ctx.exports.CapBrokerEntrypoint({ props: { roomId, token } });

    if (url.pathname === '/run-direct') {
      const charges = [];
      const capabilities = body.withChargeCap
        ? {
            chargeCustomer: createLinearCapability('charge', body.target || 'stripe:acct_1', async (amt) => {
              charges.push(amt);
              return { charged: amt };
            }),
          }
        : {};
      const res = await runInCfLoaderRoom({
        loader: env.LOADER,
        artifactSource: body.artifactSource,
        capabilities,
        capRegistry,
        makeCapBrokerStub,
      });
      return Response.json({
        ...res,
        charges,
        activeRoomsAfter: capRegistry.activeRoomCount(),
      });
    }

    if (url.pathname === '/run-broker') {
      const broker = await createBoundRoomBroker({
        ownerNamedTargets: body.ownerNamedTargets || ['stripe:acct_1'],
        loader: env.LOADER,
        capRegistry,
        makeCapBrokerStub,
      });
      const receipt = await broker.verifyArtifact({
        target: body.target,
        artifactSource: body.artifactSource,
        testRunner: (src) => !body.requireSnippet || src.includes(body.requireSnippet),
      });
      const charges = [];
      const exec = await broker.executeVerified({
        target: body.target,
        artifactSource: body.artifactSource,
        receipt,
        makeCapabilities: (target) => ({
          chargeCustomer: createLinearCapability('charge', target, async (amt) => {
            charges.push({ target, amt });
            return { charged: amt };
          }),
        }),
      });
      return Response.json({
        verified: receipt.passed,
        exec,
        charges,
        activeRoomsAfter: capRegistry.activeRoomCount(),
      });
    }

    return Response.json({ ok: false, error: 'Unknown route' }, { status: 404 });
  },
};
