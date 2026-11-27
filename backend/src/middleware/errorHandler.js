import { AppError } from '../utils/errors.js';

export function notFound(req, res, next) {
  next(new AppError(404, 'Resource not found.', 'NOT_FOUND'));
}

export function errorHandler(logger) {
  return (error, req, res, next) => {
    if (res.headersSent) {
      next(error);
      return;
    }
    const status = error instanceof AppError ? error.status : 500;
    if (status >= 500) logger.error('request error', { path: req.path, error: error.message });
    res.status(status).json({
      success: false,
      error: {
        message: status >= 500 ? 'Internal server error.' : error.message,
        code: error.code || 'INTERNAL',
        details: error instanceof AppError ? error.details : undefined,
      },
    });
  };
}
