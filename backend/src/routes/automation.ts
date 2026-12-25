/**
 * Automation endpoints for external schedulers (GitHub Actions, cron, etc.).
 *
 * Authentication is a single static bearer token (`VULNBOARD_SERVICE_TOKEN`),
 * separate from user JWTs: it can only trigger the jobs below and cannot read
 * findings or any other tenant data. Both endpoints always cover every tenant;
 * tenant-scoped runs use the CLI (`--tenant`) or a super-admin user token is
 * not needed here. Credentials, feed URLs and tokens are never accepted from
 * the request, stored in the database, or echoed in responses.
 */
import { Router } from 'express';
import { requireServiceToken } from '../middleware/serviceAuth';
import { ThreatIntelRefreshRequestSchema, TicketSyncRequestSchema } from '../schemas';
import {
  refreshThreatIntel,
  ThreatIntelRefreshError,
} from '../services/threatIntelRefresh';
import { syncTickets } from '../services/ticketSync';
import {
  TicketError,
  TicketProviderConfigError,
  TicketProviderRequestError,
} from '../services/ticketProviders';

const router = Router();
router.use(requireServiceToken);

const ACTOR = 'automation:service-token';

/** POST /api/automation/threat-intel/refresh — refresh EPSS/KEV for all tenants. */
router.post('/threat-intel/refresh', async (req, res, next) => {
  const parsed = ThreatIntelRefreshRequestSchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    res.status(400).json({ message: parsed.error.issues[0].message });
    return;
  }
  try {
    const summary = await refreshThreatIntel({
      // Automation runs are system-wide; THREAT_INTEL_REFRESH_TENANT only scopes
      // the CLI/scheduler so one replica's tenant setting cannot shrink a
      // service-token run.
      tenantId: null,
      audit: { req, actorSub: ACTOR, actorEmail: ACTOR, trigger: 'automation' },
    });
    res.json(summary);
  } catch (error) {
    if (error instanceof ThreatIntelRefreshError) {
      res.status(error.statusCode).json({ message: error.message });
      return;
    }
    next(error);
  }
});

/** POST /api/automation/tickets/sync — poll linked Jira/Linear/GitHub tickets for all tenants. */
router.post('/tickets/sync', async (req, res, next) => {
  const parsed = TicketSyncRequestSchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    res.status(400).json({ message: parsed.error.issues[0].message });
    return;
  }
  try {
    const summary = await syncTickets({
      // Always all tenants; TICKET_SYNC_TENANT only scopes the CLI/scheduler.
      tenantId: null,
      provider: parsed.data.provider,
      autoClose: parsed.data.autoClose,
      comment: parsed.data.comment,
      audit: { req, actorSub: ACTOR, actorEmail: ACTOR, trigger: 'automation' },
    });
    res.json(summary);
  } catch (error) {
    if (error instanceof TicketProviderConfigError) {
      res.status(error.statusCode).json({ message: error.message, missing: error.missing });
      return;
    }
    if (error instanceof TicketProviderRequestError) {
      res.status(error.statusCode).json({ message: error.message, provider: error.provider });
      return;
    }
    if (error instanceof TicketError) {
      res.status(error.statusCode).json({ message: error.message });
      return;
    }
    next(error);
  }
});

export default router;
