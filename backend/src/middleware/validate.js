import { AppError } from '../utils/errors.js';

export function validate(schema) {
  return (req, res, next) => {
    const parsed = schema.safeParse({
      body: req.body ?? {},
      params: req.params ?? {},
      query: req.query ?? {},
    });
    if (!parsed.success) {
      next(new AppError(400, 'Request validation failed.', 'VALIDATION', parsed.error.flatten()));
      return;
    }
    req.valid = parsed.data;
    next();
  };
}
