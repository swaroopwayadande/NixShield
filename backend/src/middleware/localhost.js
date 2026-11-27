import { isLoopbackAddress } from '../utils/loopback.js';

export function requireLocalhost(req, res, next) {
  const address = req.socket?.remoteAddress || '';
  if (!isLoopbackAddress(address)) {
    res.status(403).json({
      error: {
        message: 'This auditor is restricted to localhost. Use an SSH tunnel for remote viewing.',
        code: 'LOCALHOST_ONLY',
      },
    });
    return;
  }
  next();
}
