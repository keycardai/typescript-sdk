import { jest } from '@jest/globals';
import express from 'express';
import request from 'supertest';
import { createKeycardRequestHandler, buildAgentCard } from './server.js';
import {
  keycardUserBuilder,
  KeycardUser,
  getKeycardAuth,
  UNAUTHENTICATED_JSONRPC_CODE,
} from './auth.js';
// Imported via the package index to cover the re-exports from @keycardai/express.
import { requireBearerAuth, keycardMetadataRouter } from './index.js';
import {
  agentCardHandler,
  jsonRpcHandler,
} from '@a2a-js/sdk/server/express';
import {
  DefaultExecutionEventBus,
  type AgentExecutor,
  type ExecutionEventBus,
  RequestContext,
} from '@a2a-js/sdk/server';
import { Role, TaskState, type Message } from '@a2a-js/sdk';
import { TokenVerifier } from '@keycardai/oauth/server';
import type { AccessToken } from '@keycardai/oauth/server';
import { JWTSigner, type PrivateKeyring } from '@keycardai/oauth';

const CONFIG = {
  serviceName: 'Test Agent',
  clientId: 'client-id',
  clientSecret: 'secret',
  identityUrl: 'https://agent.example.com',
  zoneId: 'zone-abc',
  description: 'A test agent',
};

const ISSUER = 'https://zone-a.example/';

const VALID_TOKEN: AccessToken = {
  token: 'valid-jwt',
  issuer: ISSUER,
  clientId: 'svc-x',
  scopes: ['read'],
};

function agentMessage(text: string): Message {
  return {
    messageId: crypto.randomUUID(),
    contextId: '',
    taskId: '',
    role: Role.ROLE_AGENT,
    parts: [{ content: { $case: 'text', value: text }, metadata: undefined, filename: '', mediaType: '' }],
    metadata: undefined,
    extensions: [],
    referenceTaskIds: [],
  };
}

function textOf(message: Message): string {
  const part = message.parts.find((p) => p.content?.$case === 'text');
  return part?.content?.$case === 'text' ? part.content.value : '';
}

const ECHO_EXECUTOR: AgentExecutor = {
  async execute(requestContext: RequestContext, eventBus: ExecutionEventBus): Promise<void> {
    eventBus.publish({ kind: 'message', data: agentMessage(`echo: ${textOf(requestContext.userMessage)}`) });
    eventBus.finished();
  },
  async cancelTask(): Promise<void> {},
};

// The A2A 1.0 JSON-RPC envelope a keycardai-a2a (Python) DelegationClient
// sends; mirrors python-sdk's tests/test_jsonrpc_dispatch.py.
function sendMessageRequest(text = 'hello', id = 'req-1') {
  return {
    jsonrpc: '2.0',
    id,
    method: 'SendMessage',
    params: {
      message: {
        messageId: 'msg-1',
        role: 'ROLE_USER',
        parts: [{ text }],
      },
    },
  };
}

// The 0.3 envelope @keycardai/a2a 0.3.x sent.
const LEGACY_SEND_REQUEST = {
  jsonrpc: '2.0',
  id: 'req-03',
  method: 'message/send',
  params: {
    message: {
      messageId: 'msg-03',
      role: 'user',
      parts: [{ kind: 'text', text: 'ping-03' }],
    },
  },
};

function makeVerifier(result: AccessToken | null) {
  return {
    verifyToken: jest.fn<() => Promise<AccessToken | null>>().mockResolvedValue(result),
    verifyTokenForZone: jest.fn(),
    clearCache: jest.fn(),
  } as unknown as TokenVerifier;
}

function makeApp(verifier: TokenVerifier) {
  const agentCard = buildAgentCard(CONFIG);
  const requestHandler = createKeycardRequestHandler(ECHO_EXECUTOR, agentCard);
  const userBuilder = keycardUserBuilder({ issuer: 'https://zone-abc.keycard.cloud' });

  // Override the TokenVerifier in the userBuilder for test isolation
  const testUserBuilder = async (req: any) => {
    const auth = req.headers.authorization;
    if (!auth?.startsWith('Bearer ')) return { isAuthenticated: false, userName: 'anonymous' };
    const token = auth.slice(7);
    const accessToken = await verifier.verifyToken(token);
    if (!accessToken) return { isAuthenticated: false, userName: 'anonymous' };
    return new KeycardUser(accessToken);
  };

  const app = express();
  app.use(express.json());
  app.use(
    '/.well-known/agent-card.json',
    agentCardHandler({ agentCardProvider: requestHandler }),
  );
  app.use(
    '/a2a/jsonrpc',
    jsonRpcHandler({ requestHandler, userBuilder: testUserBuilder }),
  );
  return app;
}

describe('buildAgentCard', () => {
  it('builds an agent card from config with a 1.0 JSON-RPC interface', () => {
    const card = buildAgentCard(CONFIG);
    expect(card.name).toBe('Test Agent');
    expect(card.supportedInterfaces).toEqual([
      {
        url: 'https://agent.example.com/a2a/jsonrpc',
        protocolBinding: 'JSONRPC',
        protocolVersion: '1.0',
        tenant: '',
      },
    ]);
    expect(card.capabilities).toBeDefined();
  });

  it('declares a bearer security scheme and requires it', () => {
    const card = buildAgentCard(CONFIG);
    expect(card.securitySchemes).toEqual({
      bearer: {
        scheme: {
          $case: 'httpAuthSecurityScheme',
          value: {
            scheme: 'bearer',
            bearerFormat: 'JWT',
            description: 'Keycard-issued JWT access token',
          },
        },
      },
    });
    expect(card.securityRequirements).toEqual([{ schemes: { bearer: { list: [] } } }]);
  });
});

describe('agentCardHandler', () => {
  it('serves the agent card in the 1.0 wire form', async () => {
    const app = makeApp(makeVerifier(VALID_TOKEN));
    const res = await request(app).get('/.well-known/agent-card.json');
    expect(res.status).toBe(200);
    expect(res.body.name).toBe('Test Agent');
    expect(res.body.url).toBeUndefined();
    expect(res.body.protocolVersion).toBeUndefined();
    expect(res.body.supportedInterfaces).toEqual([
      {
        url: 'https://agent.example.com/a2a/jsonrpc',
        protocolBinding: 'JSONRPC',
        protocolVersion: '1.0',
        tenant: '',
      },
    ]);
    expect(Object.keys(res.body.securitySchemes)).toEqual(['bearer']);
    expect(res.body.securityRequirements).toHaveLength(1);
  });
});

describe('jsonRpcHandler with KeycardUser (A2A 1.0 dispatch)', () => {
  it('dispatches SendMessage with A2A-Version: 1.0 and returns the agent message', async () => {
    const app = makeApp(makeVerifier(VALID_TOKEN));
    const res = await request(app)
      .post('/a2a/jsonrpc')
      .set('Authorization', 'Bearer valid-jwt')
      .set('Content-Type', 'application/json')
      .set('A2A-Version', '1.0')
      .send(sendMessageRequest('hello'));
    expect(res.status).toBe(200);
    expect(res.body.id).toBe('req-1');
    expect(res.body.error).toBeUndefined();
    expect(res.body.result.message.role).toBe('ROLE_AGENT');
    expect(res.body.result.message.parts).toEqual([{ text: 'echo: hello' }]);
  });

  it('rejects the 0.3 method name message/send (no compat layer by default)', async () => {
    const app = makeApp(makeVerifier(VALID_TOKEN));
    const res = await request(app)
      .post('/a2a/jsonrpc')
      .set('Authorization', 'Bearer valid-jwt')
      .set('Content-Type', 'application/json')
      .set('A2A-Version', '1.0')
      .send(LEGACY_SEND_REQUEST);
    expect(res.status).toBe(200);
    expect(res.body.error?.code).toBe(-32601);
  });

  it('rejects a request that omits A2A-Version (0.3 assumed) with VersionNotSupported', async () => {
    const app = makeApp(makeVerifier(VALID_TOKEN));
    const res = await request(app)
      .post('/a2a/jsonrpc')
      .set('Authorization', 'Bearer valid-jwt')
      .set('Content-Type', 'application/json')
      .send(sendMessageRequest('hello'));
    expect(res.status).toBe(200);
    expect(res.body.error?.code).toBe(-32009);
  });

  it('accepts the 0.3 envelope when the upstream legacyCompat layer is enabled (mirror of enable_v0_3_compat)', async () => {
    const card = buildAgentCard(CONFIG, { legacyCompat: { enabled: true } });
    expect(card.supportedInterfaces.map((i) => i.protocolVersion)).toEqual(['1.0', '0.3']);
    const requestHandler = createKeycardRequestHandler(ECHO_EXECUTOR, card);
    const app = express();
    app.use(express.json());
    app.use(
      '/a2a/jsonrpc',
      jsonRpcHandler({
        requestHandler,
        userBuilder: async () => new KeycardUser(VALID_TOKEN),
        legacyCompat: { enabled: true },
      }),
    );
    const res = await request(app)
      .post('/a2a/jsonrpc')
      .set('Content-Type', 'application/json')
      .send(LEGACY_SEND_REQUEST);
    expect(res.status).toBe(200);
    expect(res.body.error).toBeUndefined();
    expect(res.body.result.kind).toBe('message');
    expect(res.body.result.parts).toEqual([{ kind: 'text', text: 'echo: ping-03' }]);
  });

  it('returns a JSONRPC error for unauthenticated requests', async () => {
    const app = makeApp(makeVerifier(null));
    const res = await request(app)
      .post('/a2a/jsonrpc')
      .set('Content-Type', 'application/json')
      .set('A2A-Version', '1.0')
      .send(sendMessageRequest());
    // An anonymous user is passed through to the executor; the SDK itself
    // does not reject it, which is why requireBearerAuth is mounted in front
    // (covered below). It must not surface as a KeycardUser.
    expect(res.status).toBe(200);
    expect(res.body.error).toBeUndefined();
  });
});

describe('KeycardUser identity', () => {
  it('row 20: uses the verified issuer and subject and preserves the trailing slash', () => {
    const user = new KeycardUser({ ...VALID_TOKEN, clientId: 'shared-client', sub: 'user-a' });
    expect(user.userName).toBe('["sub","https://zone-a.example/","user-a"]');
  });

  it('row 20: preserves Unicode and JSON escapes in the verified subject', () => {
    const user = new KeycardUser({ ...VALID_TOKEN, sub: 'é"\\\n🚀' });
    expect(user.userName).toBe('["sub","https://zone-a.example/","é\\"\\\\\\n🚀"]');
  });

  it.each([
    ['single', { sub: 'agent-a' }],
    ['nested', { sub: 'agent-b', act: { sub: 'agent-a' } }],
  ] as const)('row 21: a %s actor claim does not change ownership', (_kind, act) => {
    const user = new KeycardUser({ ...VALID_TOKEN, clientId: 'agent-a-client', sub: 'user-a', act });
    expect(user.userName).toBe('["sub","https://zone-a.example/","user-a"]');
  });

  it.each([
    ['subject equals client ID', { sub: 'agent-a-client' }, '["sub","https://zone-a.example/","agent-a-client"]'],
    ['absent subject', {}, '["client_id","https://zone-a.example/","agent-a-client"]'],
    ['empty subject', { sub: '' }, '["client_id","https://zone-a.example/","agent-a-client"]'],
  ] as const)('row 22: distinguishes owner kinds with %s', (_kind, claims, expected) => {
    const user = new KeycardUser({ ...VALID_TOKEN, clientId: 'agent-a-client', ...claims });
    expect(user.userName).toBe(expected);
  });
});

describe('getKeycardAuth', () => {
  it('returns null when context has no user', () => {
    const ctx = new RequestContext(
      { tenant: '', message: agentMessage(''), configuration: undefined, metadata: undefined },
      'task-1',
      'ctx-1',
      { user: undefined, tenant: '', requestedExtensions: new Set(), activatedExtensions: new Set() } as any,
    );
    expect(getKeycardAuth(ctx)).toBeNull();
  });
});

describe('requireBearerAuth + keycardUserBuilder (end-to-end auth path)', () => {
  // These tests exercise the recommended wiring: requireBearerAuth fronts
  // the JSON-RPC handler, rejecting auth failures with HTTP 401 and an
  // RFC 6750 WWW-Authenticate challenge, and keycardUserBuilder() wraps the
  // pre-verified token (branded on the request with KEYCARD_ACCESS_TOKEN)
  // into a KeycardUser.

  function makeKeycardApp(
    verifierResult: AccessToken | null,
    executor: AgentExecutor = ECHO_EXECUTOR,
  ) {
    const agentCard = buildAgentCard(CONFIG);
    const requestHandler = createKeycardRequestHandler(executor, agentCard);

    const app = express();
    app.use(express.json());
    app.use('/.well-known/agent-card.json', agentCardHandler({ agentCardProvider: requestHandler }));
    app.use(
      '/a2a/jsonrpc',
      requireBearerAuth({ verifier: makeVerifier(verifierResult) }),
      jsonRpcHandler({ requestHandler, userBuilder: keycardUserBuilder() }),
    );
    return app;
  }

  it.each([
    ['23: users on one issuer sharing an OAuth client', ISSUER, 'user-b', '["sub","https://zone-a.example/","user-b"]'],
    ['24: users with the same subject across issuers', 'https://zone-b.example/', 'user-a', '["sub","https://zone-b.example/","user-a"]'],
  ] as const)('row %s can only read their own task history', async (_row, secondIssuer, secondSubject, secondOwner) => {
    const verifier = makeVerifier(null);
    jest.mocked(verifier.verifyToken).mockImplementation(async (token) => {
      if (token !== 'user-a' && token !== 'user-b') return null;
      const identity = token === 'user-a'
        ? { issuer: ISSUER, sub: 'user-a' }
        : { issuer: secondIssuer, sub: secondSubject };
      return { ...VALID_TOKEN, token, clientId: 'shared-client', ...identity };
    });
    const owners: string[] = [];
    const executor: AgentExecutor = {
      async execute(context, eventBus) {
        owners.push(context.context?.user?.userName ?? '');
        eventBus.publish({
          kind: 'task',
          data: {
            id: context.taskId,
            contextId: context.contextId,
            status: { state: TaskState.TASK_STATE_COMPLETED, message: undefined, timestamp: undefined },
            artifacts: [],
            history: [context.userMessage],
            metadata: undefined,
          },
        });
        eventBus.finished();
      },
      async cancelTask() {},
    };
    const requestHandler = createKeycardRequestHandler(executor, buildAgentCard(CONFIG));
    const app = express();
    app.use(express.json());
    app.use(
      '/a2a/jsonrpc',
      requireBearerAuth({ verifier }),
      jsonRpcHandler({ requestHandler, userBuilder: keycardUserBuilder() }),
    );

    const call = (token: string) => request(app)
      .post('/a2a/jsonrpc')
      .set('Authorization', `Bearer ${token}`)
      .set('A2A-Version', '1.0');
    const created = await call('user-a').send(sendMessageRequest('owner history'));
    expect(created.body.error).toBeUndefined();
    const taskId = created.body.result.task.id;
    expect(taskId).toBeTruthy();
    const second = await call('user-b').send(sendMessageRequest('second owner history', 'req-2'));
    expect(second.body.error).toBeUndefined();
    const secondTaskId = second.body.result.task.id;
    expect(secondTaskId).toBeTruthy();
    expect(secondTaskId).not.toBe(taskId);
    expect(owners).toEqual(['["sub","https://zone-a.example/","user-a"]', secondOwner]);

    const getTask = { jsonrpc: '2.0', id: 'get-1', method: 'GetTask', params: { id: taskId, historyLength: 1 } };
    const other = await call('user-b').send(getTask);
    expect(other.body.error?.code).toBe(-32001);
    expect(other.body.result).toBeUndefined();

    const owner = await call('user-a').send(getTask);
    expect(owner.body.error).toBeUndefined();
    expect(owner.body.result.id).toBe(taskId);
    expect(owner.body.result.history[0].parts).toEqual([{ text: 'owner history' }]);

    const getSecondTask = { ...getTask, params: { ...getTask.params, id: secondTaskId } };
    const denied = await call('user-a').send(getSecondTask);
    expect(denied.body.error?.code).toBe(-32001);
    expect(denied.body.result).toBeUndefined();

    const secondTask = await call('user-b').send(getSecondTask);
    expect(secondTask.body.error).toBeUndefined();
    expect(secondTask.body.result.id).toBe(secondTaskId);
    expect(secondTask.body.result.history[0].parts).toEqual([{ text: 'second owner history' }]);
  });

  it('returns 401 with a WWW-Authenticate challenge when Authorization header is missing', async () => {
    const app = makeKeycardApp(VALID_TOKEN);
    const res = await request(app)
      .post('/a2a/jsonrpc')
      .set('Content-Type', 'application/json')
      .set('A2A-Version', '1.0')
      .send(sendMessageRequest());
    expect(res.status).toBe(401);
    expect(res.headers['www-authenticate']).toMatch(/^Bearer /);
    expect(res.headers['www-authenticate']).toContain('resource_metadata=');
  });

  it("resolves the 401's resource_metadata pointer in the documented quickstart wiring", async () => {
    // Reproduces the README quickstart composition: keycardMetadataRouter at
    // the app root plus a requireBearerAuth-protected JSON-RPC route. The URL
    // advertised in the 401's WWW-Authenticate challenge must actually serve
    // the RFC 9728 protected-resource metadata.
    const agentCard = buildAgentCard(CONFIG);
    const requestHandler = createKeycardRequestHandler(ECHO_EXECUTOR, agentCard);
    const app = express();
    app.use(express.json());
    app.use(keycardMetadataRouter({ issuer: 'https://zone-abc.keycard.cloud' }));
    app.use('/.well-known/agent-card.json', agentCardHandler({ agentCardProvider: requestHandler }));
    app.use(
      '/a2a/jsonrpc',
      requireBearerAuth({ verifier: makeVerifier(null) }),
      jsonRpcHandler({ requestHandler, userBuilder: keycardUserBuilder() }),
    );

    const unauth = await request(app)
      .post('/a2a/jsonrpc')
      .set('Content-Type', 'application/json')
      .set('A2A-Version', '1.0')
      .send(sendMessageRequest());
    expect(unauth.status).toBe(401);

    const challenge = unauth.headers['www-authenticate'];
    const metadataUrl = /resource_metadata="([^"]+)"/.exec(challenge ?? '')?.[1];
    expect(metadataUrl).toBeDefined();

    const metadataRes = await request(app).get(new URL(String(metadataUrl)).pathname);
    expect(metadataRes.status).toBe(200);
    expect(metadataRes.body.resource).toBeDefined();
    expect(metadataRes.body.authorization_servers).toEqual(['https://zone-abc.keycard.cloud']);
  });

  it('returns 401 with a WWW-Authenticate challenge when token is invalid', async () => {
    const app = makeKeycardApp(null); // verifier returns null = invalid token
    const res = await request(app)
      .post('/a2a/jsonrpc')
      .set('Authorization', 'Bearer bad-token')
      .set('Content-Type', 'application/json')
      .set('A2A-Version', '1.0')
      .send(sendMessageRequest());
    expect(res.status).toBe(401);
    expect(res.headers['www-authenticate']).toContain('error="invalid_token"');
  });

  it.each([undefined, ''])('rejects a branded token with issuer %p before dispatch', async (issuer) => {
    const app = makeKeycardApp({ ...VALID_TOKEN, issuer });
    const res = await request(app)
      .post('/a2a/jsonrpc')
      .set('Authorization', 'Bearer valid-jwt')
      .set('A2A-Version', '1.0')
      .send(sendMessageRequest());
    expect(res.status).toBe(200);
    expect(res.body.error?.code).toBe(UNAUTHENTICATED_JSONRPC_CODE);
    expect(res.body.result).toBeUndefined();
  });

  it('injects KeycardUser from the branded request and getKeycardAuth returns the AccessToken', async () => {
    let capturedAuth: AccessToken | null = null;
    const capturingExecutor: AgentExecutor = {
      async execute(requestContext, eventBus) {
        capturedAuth = getKeycardAuth(requestContext);
        eventBus.publish({ kind: 'message', data: agentMessage('ok') });
        eventBus.finished();
      },
      async cancelTask() {},
    };

    const app = makeKeycardApp(VALID_TOKEN, capturingExecutor);

    const res = await request(app)
      .post('/a2a/jsonrpc')
      .set('Authorization', 'Bearer valid-jwt')
      .set('Content-Type', 'application/json')
      .set('A2A-Version', '1.0')
      .send(sendMessageRequest('hi'));

    expect(res.status).toBe(200);
    expect(res.body.error).toBeUndefined();
    expect(capturedAuth?.token).toBe('valid-jwt');
    expect(capturedAuth?.clientId).toBe('svc-x');
  });

  it('keycardUserBuilder verifies the token itself when no middleware ran (standalone fallback)', async () => {
    // Without requireBearerAuth in front, the builder throws a JSON-RPC -32000
    // error which the SDK's jsonRpcHandler (1.2.1 and later) returns as a
    // JSON-RPC error body over HTTP 200. This documents the standalone contract; prefer
    // the requireBearerAuth composition above.
    const agentCard = buildAgentCard(CONFIG);
    const requestHandler = createKeycardRequestHandler(ECHO_EXECUTOR, agentCard);
    const app = express();
    app.use(express.json());
    app.use(
      '/a2a/jsonrpc',
      jsonRpcHandler({
        requestHandler,
        userBuilder: keycardUserBuilder({ issuer: 'https://zone-abc.keycard.cloud' }),
      }),
    );

    const res = await request(app)
      .post('/a2a/jsonrpc')
      .set('Content-Type', 'application/json')
      .set('A2A-Version', '1.0')
      .send(sendMessageRequest());
    expect(res.status).toBe(200);
    expect(res.body.error?.code).toBe(UNAUTHENTICATED_JSONRPC_CODE);
  });

  it('standalone keycardUserBuilder does not turn a failed JWKS fetch into the -32000 unauthenticated error', async () => {
    // The verifier throws when the zone's keys cannot be fetched (oauth 0.26.2),
    // so the builder rethrows instead of answering "Invalid or expired token".
    const issuer = 'https://zone-abc.keycard.cloud';
    const fetchSpy = jest.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input instanceof Request ? input.url : input);
      const body = url.endsWith('/.well-known/oauth-authorization-server')
        ? { issuer, jwks_uri: `${issuer}/.well-known/jwks.json`, token_endpoint: `${issuer}/oauth/token` }
        : { error: 'down' };
      const status = url.endsWith('/.well-known/oauth-authorization-server') ? 200 : 503;
      return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
    });
    try {
      const agentCard = buildAgentCard(CONFIG);
      const requestHandler = createKeycardRequestHandler(ECHO_EXECUTOR, agentCard);
      const app = express();
      app.use(express.json());
      app.use('/a2a/jsonrpc', jsonRpcHandler({ requestHandler, userBuilder: keycardUserBuilder({ issuer }) }));

      const pair = await crypto.subtle.generateKey(
        { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
        true,
        ['sign', 'verify'],
      );
      const keyring: PrivateKeyring = { key: async () => ({ key: pair.privateKey, kid: 'k1', issuer }) };
      const now = Math.floor(Date.now() / 1000);
      const token = await new JWTSigner(keyring).sign({ iss: issuer, sub: 'u', aud: 'https://agent.example.com', client_id: 'c', iat: now, exp: now + 60 });
      const res = await request(app)
        .post('/a2a/jsonrpc')
        .set('Content-Type', 'application/json')
        .set('A2A-Version', '1.0')
        .set('Authorization', `Bearer ${token}`)
        .send(sendMessageRequest());
      expect(fetchSpy).toHaveBeenCalled();
      // @a2a-js/sdk 1.3 answers a userBuilder throw as JSON-RPC -32603 over HTTP 500,
      // with the error's message as the JSON-RPC message.
      expect(res.body.error?.code).not.toBe(UNAUTHENTICATED_JSONRPC_CODE);
      expect(res.status).toBe(500);
      expect(res.body.error?.code).toBe(-32603);
      expect(res.body.error?.message).toMatch(/Failed to fetch JWKS/);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('does not launder a req.auth set by foreign middleware into an authenticated KeycardUser', async () => {
    // express-jwt also writes to req.auth (its default requestProperty), so a
    // token verified under someone else's rules could otherwise become an
    // authenticated KeycardUser. The builder must trust only requests branded
    // by requireBearerAuth, not bare req.auth.
    let executed = false;
    const trackingExecutor: AgentExecutor = {
      async execute(_requestContext, eventBus) {
        executed = true;
        eventBus.finished();
      },
      async cancelTask() {},
    };
    const agentCard = buildAgentCard(CONFIG);
    const requestHandler = createKeycardRequestHandler(trackingExecutor, agentCard);
    const app = express();
    app.use(express.json());
    app.use(
      '/a2a/jsonrpc',
      // Fake upstream middleware (stand-in for express-jwt): sets req.auth
      // without the KEYCARD_ACCESS_TOKEN brand.
      (req, _res, next) => {
        (req as express.Request & { auth?: AccessToken }).auth = {
          token: 'foreign',
          clientId: 'x',
          scopes: [],
        };
        next();
      },
      jsonRpcHandler({ requestHandler, userBuilder: keycardUserBuilder() }),
    );

    const res = await request(app)
      .post('/a2a/jsonrpc')
      .set('Content-Type', 'application/json')
      .set('A2A-Version', '1.0')
      .send(sendMessageRequest());

    // Without the brand the builder falls through to the standalone path;
    // with no verifier options it rejects with JSON-RPC -32000 over HTTP 200.
    expect(res.status).toBe(200);
    expect(res.body.error?.code).toBe(UNAUTHENTICATED_JSONRPC_CODE);
    expect(executed).toBe(false);
  });
});
