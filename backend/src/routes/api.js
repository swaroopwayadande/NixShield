import { Router } from 'express';
import { createApiController } from '../controllers/apiController.js';
import { validate } from '../middleware/validate.js';
import {
  compareHistorySchema,
  findingIdSchema,
  listFindingsSchema,
  listScansSchema,
  noInputSchema,
  scanIdSchema,
  updateStatusSchema,
} from './schemas.js';

export function createApiRouter({ db, scans, config }) {
  const api = createApiController({ db, scans, config });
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
  router.get('/audit/users', validate(noInputSchema), api.moduleAudit('users'));
  router.post('/audit/run/users', validate(noInputSchema), api.runModuleAudit('users'));
  router.get('/audit/permissions', validate(noInputSchema), api.moduleAudit('permissions'));
  router.post('/audit/run/permissions', validate(noInputSchema), api.runModuleAudit('permissions'));
  router.post('/scans', validate(noInputSchema), api.createScan);
  router.get('/scans', validate(listScansSchema), api.listScans);
  router.get('/scans/:id', validate(scanIdSchema), api.getScan);
  router.get('/history', validate(listScansSchema), api.history);
  router.get('/history/compare', validate(compareHistorySchema), api.compareHistory);
  router.delete('/history/:id', validate(scanIdSchema), api.deleteHistory);
  router.get('/settings', validate(noInputSchema), api.settings);
  router.get('/findings', validate(listFindingsSchema), api.listFindings);
  router.get('/findings/:id', validate(findingIdSchema), api.getOneFinding);
  router.patch('/findings/:id/status', validate(updateStatusSchema), api.patchStatus);
  router.get('/reports/all/json', validate(noInputSchema), api.reportAll('json'));
  router.get('/reports/all/html', validate(noInputSchema), api.reportAll('html'));
  router.get('/reports/:id/json', validate(scanIdSchema), api.report('json'));
  router.get('/reports/:id/html', validate(scanIdSchema), api.report('html'));
  router.get('/reports/:id/csv', validate(scanIdSchema), api.report('csv'));
  router.get('/reports/:id/pdf', validate(scanIdSchema), api.report('pdf'));

  return router;
}
