import { Router } from 'express';
import { createApiController } from '../controllers/apiController.js';
import { validate } from '../middleware/validate.js';
import {
  findingIdSchema,
  listFindingsSchema,
  listScansSchema,
  noInputSchema,
  scanIdSchema,
  updateStatusSchema,
} from './schemas.js';

export function createApiRouter({ db, scans }) {
  const api = createApiController({ db, scans });
  const router = Router();

  router.get('/health', validate(noInputSchema), api.health);
  router.get('/system', validate(noInputSchema), api.system);
  router.get('/system/info', validate(noInputSchema), api.system);
  router.get('/modules', validate(noInputSchema), api.modules);
  router.get('/audit/overview', validate(noInputSchema), api.overview);
  router.get('/audit/ssh', validate(noInputSchema), api.moduleAudit('ssh'));
  router.post('/audit/run/ssh', validate(noInputSchema), api.runModuleAudit('ssh'));
  router.get('/audit/firewall', validate(noInputSchema), api.moduleAudit('firewall'));
  router.post('/audit/run/firewall', validate(noInputSchema), api.runModuleAudit('firewall'));
  router.post('/scans', validate(noInputSchema), api.createScan);
  router.get('/scans', validate(listScansSchema), api.listScans);
  router.get('/scans/:id', validate(scanIdSchema), api.getScan);
  router.get('/findings', validate(listFindingsSchema), api.listFindings);
  router.get('/findings/:id', validate(findingIdSchema), api.getOneFinding);
  router.patch('/findings/:id/status', validate(updateStatusSchema), api.patchStatus);
  router.get('/reports/:id/json', validate(scanIdSchema), api.report('json'));
  router.get('/reports/:id/html', validate(scanIdSchema), api.report('html'));
  router.get('/reports/:id/pdf', validate(scanIdSchema), api.report('pdf'));

  return router;
}
