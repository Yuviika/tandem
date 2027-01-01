import "dotenv/config";
import { createHash, randomBytes } from "node:crypto";
import bcrypt from "bcryptjs";
import cookieParser from "cookie-parser";
import cors from "cors";
import express, {
  type NextFunction,
  type Request,
  type Response
} from "express";
import { Prisma, PrismaClient, WorkspaceRole } from "@prisma/client";
import { z } from "zod";

const envSchema = z.object({
  API_PORT: z.coerce.number().int().positive().default(4000),
  WEB_ORIGIN: z.string().url().default("http://localhost:3000"),
  NODE_ENV: z.enum(["development", "test", "production"]).default("development")
});
const env = envSchema.parse(process.env);

const prisma = new PrismaClient();
const app = express();
const sessionCookie = "tandem_session";
const sessionLifetimeMs = 1000 * 60 * 60 * 24 * 14;

function routeParam(request: Request, name: string): string {
  const value = request.params[name];
  return Array.isArray(value) ? value[0] ?? "" : value ?? "";
}

app.use(cors({ origin: env.WEB_ORIGIN, credentials: true }));
app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());

function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

function publicUser(user: {
  id: string;
  email: string;
  name: string;
  avatarUrl: string | null;
}) {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    avatarUrl: user.avatarUrl
  };
}

function setSessionCookie(response: Response, token: string): void {
  response.cookie(sessionCookie, token, {
    httpOnly: true,
    secure: env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: sessionLifetimeMs
  });
}

function clearSessionCookie(response: Response): void {
  response.clearCookie(sessionCookie, {
    httpOnly: true,
    secure: env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/"
  });
}

type AsyncHandler = (
  request: Request,
  response: Response,
  next: NextFunction
) => Promise<unknown>;

function asyncRoute(handler: AsyncHandler) {
  return (request: Request, response: Response, next: NextFunction) => {
    void handler(request, response, next).catch(next);
  };
}

const requireAuth = asyncRoute(async (_request, response, next) => {
  const token = response.req.cookies?.[sessionCookie] as string | undefined;

  if (!token) {
    response.status(401).json({ error: "UNAUTHENTICATED" });
    return;
  }

  const session = await prisma.session.findUnique({
    where: { tokenHash: hashToken(token) },
    include: { user: true }
  });

  if (!session || session.expiresAt <= new Date()) {
    if (session) {
      await prisma.session.delete({ where: { id: session.id } });
    }
    clearSessionCookie(response);
    response.status(401).json({ error: "SESSION_EXPIRED" });
    return;
  }

  response.locals.user = session.user;
  next();
});

function currentUser(response: Response) {
  return response.locals.user as {
    id: string;
    email: string;
    name: string;
    avatarUrl: string | null;
  };
}

async function membershipFor(workspaceId: string, userId: string) {
  return prisma.workspaceMembership.findUnique({
    where: {
      workspaceId_userId: { workspaceId, userId }
    }
  });
}

function requireRole(...roles: WorkspaceRole[]) {
  return asyncRoute(async (request, response, next) => {
    const workspaceId = routeParam(request, "workspaceId");
    const membership = await membershipFor(workspaceId, currentUser(response).id);

    if (!membership) {
      response.status(404).json({ error: "WORKSPACE_NOT_FOUND" });
      return;
    }

    if (!roles.includes(membership.role)) {
      response.status(403).json({ error: "INSUFFICIENT_ROLE" });
      return;
    }

    response.locals.membership = membership;
    next();
  });
}

function slugify(value: string): string {
  return value
    .normalize("NFKD")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 48);
}

const signupSchema = z.object({
  email: z.string().trim().email().max(254),
  name: z.string().trim().min(1).max(80),
  password: z.string().min(10).max(128)
});

app.get("/api/v1/health", (_request, response) => {
  response.json({ status: "ok", service: "tandem-api" });
});

app.post(
  "/api/v1/auth/signup",
  asyncRoute(async (request, response) => {
    const parsed = signupSchema.safeParse(request.body);
    if (!parsed.success) {
      response.status(400).json({
        error: "INVALID_INPUT",
        details: parsed.error.flatten()
      });
      return;
    }

    const email = parsed.data.email.toLowerCase();
    const existing = await prisma.user.findUnique({ where: { email } });

    if (existing) {
      response.status(409).json({ error: "EMAIL_ALREADY_REGISTERED" });
      return;
    }

    const passwordHash = await bcrypt.hash(parsed.data.password, 12);
    const user = await prisma.user.create({
      data: {
        email,
        name: parsed.data.name,
        passwordHash
      }
    });

    const token = randomBytes(32).toString("base64url");
    await prisma.session.create({
      data: {
        tokenHash: hashToken(token),
        userId: user.id,
        expiresAt: new Date(Date.now() + sessionLifetimeMs)
      }
    });

    setSessionCookie(response, token);
    response.status(201).json({ user: publicUser(user) });
  })
);

app.post(
  "/api/v1/auth/login",
  asyncRoute(async (request, response) => {
    const parsed = z.object({
      email: z.string().trim().email().max(254),
      password: z.string().min(1).max(128)
    }).safeParse(request.body);

    if (!parsed.success) {
      response.status(400).json({ error: "INVALID_INPUT" });
      return;
    }

    const user = await prisma.user.findUnique({
      where: { email: parsed.data.email.toLowerCase() }
    });

    if (!user || !(await bcrypt.compare(parsed.data.password, user.passwordHash))) {
      response.status(401).json({ error: "INVALID_CREDENTIALS" });
      return;
    }

    const token = randomBytes(32).toString("base64url");
    await prisma.session.create({
      data: {
        tokenHash: hashToken(token),
        userId: user.id,
        expiresAt: new Date(Date.now() + sessionLifetimeMs)
      }
    });

    setSessionCookie(response, token);
    response.json({ user: publicUser(user) });
  })
);

app.post(
  "/api/v1/auth/logout",
  requireAuth,
  asyncRoute(async (request, response) => {
    const token = request.cookies?.[sessionCookie] as string | undefined;
    if (token) {
      await prisma.session.deleteMany({ where: { tokenHash: hashToken(token) } });
    }
    clearSessionCookie(response);
    response.status(204).end();
  })
);

app.get("/api/v1/auth/me", requireAuth, (_request, response) => {
  response.json({ user: publicUser(currentUser(response)) });
});

app.patch(
  "/api/v1/users/me",
  requireAuth,
  asyncRoute(async (request, response) => {
    const parsed = z.object({
      name: z.string().trim().min(1).max(80).optional(),
      avatarUrl: z.string().url().nullable().optional()
    }).safeParse(request.body);

    if (!parsed.success || Object.keys(parsed.data ?? {}).length === 0) {
      response.status(400).json({ error: "INVALID_INPUT" });
      return;
    }

    const user = await prisma.user.update({
      where: { id: currentUser(response).id },
      data: parsed.data
    });
    response.json({ user: publicUser(user) });
  })
);

app.get(
  "/api/v1/workspaces",
  requireAuth,
  asyncRoute(async (_request, response) => {
    const memberships = await prisma.workspaceMembership.findMany({
      where: { userId: currentUser(response).id },
      include: { workspace: true },
      orderBy: { joinedAt: "asc" }
    });

    response.json({
      workspaces: memberships.map(({ role, workspace }) => ({
        ...workspace,
        role
      }))
    });
  })
);

app.post(
  "/api/v1/workspaces",
  requireAuth,
  asyncRoute(async (request, response) => {
    const parsed = z.object({
      name: z.string().trim().min(1).max(80)
    }).safeParse(request.body);

    if (!parsed.success) {
      response.status(400).json({ error: "INVALID_INPUT" });
      return;
    }

    const baseSlug = slugify(parsed.data.name) || "workspace";
    const suffix = randomBytes(3).toString("hex");
    const slug = `${baseSlug}-${suffix}`;
    const userId = currentUser(response).id;

    const workspace = await prisma.workspace.create({
      data: {
        name: parsed.data.name,
        slug,
        ownerId: userId,
        memberships: {
          create: { userId, role: WorkspaceRole.OWNER }
        }
      }
    });

    response.status(201).json({ workspace });
  })
);

app.get(
  "/api/v1/workspaces/:workspaceId",
  requireAuth,
  requireRole(
    WorkspaceRole.OWNER,
    WorkspaceRole.ADMIN,
    WorkspaceRole.EDITOR,
    WorkspaceRole.VIEWER
  ),
  asyncRoute(async (request, response) => {
    const workspace = await prisma.workspace.findUnique({
      where: { id: routeParam(request, "workspaceId") },
      include: {
        memberships: {
          include: {
            user: {
              select: { id: true, name: true, email: true, avatarUrl: true }
            }
          }
        }
      }
    });

    if (!workspace) {
      response.status(404).json({ error: "WORKSPACE_NOT_FOUND" });
      return;
    }

    response.json({ workspace });
  })
);

app.get(
  "/api/v1/workspaces/:workspaceId/members",
  requireAuth,
  requireRole(
    WorkspaceRole.OWNER,
    WorkspaceRole.ADMIN,
    WorkspaceRole.EDITOR,
    WorkspaceRole.VIEWER
  ),
  asyncRoute(async (request, response) => {
    const members = await prisma.workspaceMembership.findMany({
      where: { workspaceId: routeParam(request, "workspaceId") },
      include: {
        user: {
          select: { id: true, name: true, email: true, avatarUrl: true }
        }
      },
      orderBy: { joinedAt: "asc" }
    });

    response.json({ members });
  })
);

app.post(
  "/api/v1/workspaces/:workspaceId/invitations",
  requireAuth,
  requireRole(WorkspaceRole.OWNER, WorkspaceRole.ADMIN),
  asyncRoute(async (request, response) => {
    const parsed = z.object({
      email: z.string().trim().email().max(254),
      role: z.enum(["ADMIN", "EDITOR", "VIEWER"]).default("EDITOR")
    }).safeParse(request.body);

    if (!parsed.success) {
      response.status(400).json({ error: "INVALID_INPUT" });
      return;
    }

    const email = parsed.data.email.toLowerCase();
    const workspaceId = routeParam(request, "workspaceId");
    const existingUser = await prisma.user.findUnique({ where: { email } });

    if (
      existingUser &&
      (await membershipFor(workspaceId, existingUser.id))
    ) {
      response.status(409).json({ error: "ALREADY_A_MEMBER" });
      return;
    }

    const rawToken = randomBytes(32).toString("base64url");
    const invitation = await prisma.invitation.create({
      data: {
        workspaceId,
        invitedById: currentUser(response).id,
        email,
        role: parsed.data.role as WorkspaceRole,
        tokenHash: hashToken(rawToken),
        expiresAt: new Date(Date.now() + 1000 * 60 * 60 * 24 * 7)
      }
    });

    // Email delivery is not configured yet. The raw token is returned for local development.
    response.status(201).json({
      invitation: {
        id: invitation.id,
        email: invitation.email,
        role: invitation.role,
        expiresAt: invitation.expiresAt,
        token: rawToken
      }
    });
  })
);

app.post(
  "/api/v1/invitations/accept",
  requireAuth,
  asyncRoute(async (request, response) => {
    const parsed = z.object({
      token: z.string().min(20).max(200)
    }).safeParse(request.body);

    if (!parsed.success) {
      response.status(400).json({ error: "INVALID_INPUT" });
      return;
    }

    const user = currentUser(response);
    const invitation = await prisma.invitation.findUnique({
      where: { tokenHash: hashToken(parsed.data.token) }
    });

    if (
      !invitation ||
      invitation.acceptedAt ||
      invitation.expiresAt <= new Date()
    ) {
      response.status(400).json({ error: "INVITATION_INVALID_OR_EXPIRED" });
      return;
    }

    if (invitation.email.toLowerCase() !== user.email.toLowerCase()) {
      response.status(403).json({ error: "INVITATION_EMAIL_MISMATCH" });
      return;
    }

    try {
      const membership = await prisma.$transaction(async (tx) => {
        const created = await tx.workspaceMembership.create({
          data: {
            workspaceId: invitation.workspaceId,
            userId: user.id,
            role: invitation.role
          }
        });

        await tx.invitation.update({
          where: { id: invitation.id },
          data: { acceptedAt: new Date() }
        });

        return created;
      });

      response.status(201).json({ membership });
    } catch (error) {
      if (
        error instanceof Prisma.PrismaClientKnownRequestError &&
        error.code === "P2002"
      ) {
        response.status(409).json({ error: "ALREADY_A_MEMBER" });
        return;
      }
      throw error;
    }
  })
);

app.patch(
  "/api/v1/workspaces/:workspaceId/members/:userId",
  requireAuth,
  requireRole(WorkspaceRole.OWNER, WorkspaceRole.ADMIN),
  asyncRoute(async (request, response) => {
    const parsed = z.object({
      role: z.enum(["ADMIN", "EDITOR", "VIEWER"])
    }).safeParse(request.body);

    if (!parsed.success) {
      response.status(400).json({ error: "INVALID_INPUT" });
      return;
    }

    const target = await membershipFor(routeParam(request, "workspaceId"), routeParam(request, "userId"));
    if (!target) {
      response.status(404).json({ error: "MEMBER_NOT_FOUND" });
      return;
    }

    if (target.role === WorkspaceRole.OWNER) {
      response.status(400).json({ error: "TRANSFER_OWNERSHIP_FIRST" });
      return;
    }

    const actorMembership = response.locals.membership as {
      role: WorkspaceRole;
    };
    if (
      actorMembership.role === WorkspaceRole.ADMIN &&
      parsed.data.role === "ADMIN"
    ) {
      response.status(403).json({ error: "ONLY_OWNER_CAN_PROMOTE_ADMIN" });
      return;
    }

    const updated = await prisma.workspaceMembership.update({
      where: {
        workspaceId_userId: {
          workspaceId: routeParam(request, "workspaceId"),
          userId: routeParam(request, "userId")
        }
      },
      data: { role: parsed.data.role as WorkspaceRole }
    });

    response.json({ membership: updated });
  })
);

app.delete(
  "/api/v1/workspaces/:workspaceId/members/:userId",
  requireAuth,
  requireRole(WorkspaceRole.OWNER, WorkspaceRole.ADMIN),
  asyncRoute(async (request, response) => {
    const target = await membershipFor(routeParam(request, "workspaceId"), routeParam(request, "userId"));
    if (!target) {
      response.status(404).json({ error: "MEMBER_NOT_FOUND" });
      return;
    }

    if (target.role === WorkspaceRole.OWNER) {
      response.status(400).json({ error: "TRANSFER_OWNERSHIP_FIRST" });
      return;
    }

    const actorMembership = response.locals.membership as {
      role: WorkspaceRole;
    };
    if (
      actorMembership.role === WorkspaceRole.ADMIN &&
      target.role === WorkspaceRole.ADMIN
    ) {
      response.status(403).json({ error: "ONLY_OWNER_CAN_REMOVE_ADMIN" });
      return;
    }

    await prisma.workspaceMembership.delete({
      where: {
        workspaceId_userId: {
          workspaceId: routeParam(request, "workspaceId"),
          userId: routeParam(request, "userId")
        }
      }
    });

    response.status(204).end();
  })
);

app.use(
  (
    error: unknown,
    _request: Request,
    response: Response,
    _next: NextFunction
  ) => {
    console.error(error);
    response.status(500).json({ error: "INTERNAL_SERVER_ERROR" });
  }
);

const server = app.listen(env.API_PORT, () => {
  console.log(`TANDEM API listening on http://localhost:${env.API_PORT}`);
});

async function shutdown() {
  server.close();
  await prisma.$disconnect();
}

process.on("SIGINT", () => void shutdown());
process.on("SIGTERM", () => void shutdown());