import 'express-async-errors';
import express, { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import frameworksRouter from './routes/frameworks';
import templatesRouter from './routes/templates';
import reportsRouter from './routes/reports';
import authRouter from './routes/auth';
import engagementsRouter from './routes/engagements';
import pdfRouter from './routes/pdf';
import scannerRouter from './routes/scanner';
import findingTemplatesRouter from './routes/findingTemplates';
import findingsRouter from './routes/findings';
import automationRouter from './routes/automation';
import { assertJwtSecret } from './middleware/auth';
import { startSchedulers } from './scheduler';

export const app = express();
// Exactly one proxy hop (the frontend nginx) so rate limits key on the real client IP.
app.set('trust proxy', 1);

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
      frameAncestors: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
    },
  },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  strictTransportSecurity: {
    maxAge: 31536000,
    includeSubDomains: true,
  },
}));
app.use((_req, res, next) => {
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
});
app.disable('x-powered-by');

const allowlist = (process.env.ALLOWED_ORIGIN || 'http://localhost:3000').split(',');
const corsOptions = {
  origin: function (origin: string | undefined, callback: (err: Error | null, allow?: boolean) => void) {
    if (!origin || allowlist.indexOf(origin) !== -1 || allowlist.includes('*')) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
};
app.use(cors(corsOptions));

// Global rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 1000, // Limit each IP to 1000 requests per `window`
  standardHeaders: true,
  legacyHeaders: false,
});
app.use('/api', limiter);

app.use(express.json({ limit: '10mb' }));

app.get('/', (_req, res) => {
  res.json({ message: 'VulnBoard API' });
});

app.use('/api/auth', authRouter);
app.use('/api/frameworks', frameworksRouter);
app.use('/api/templates', templatesRouter);
app.use('/api/reports', reportsRouter);
app.use('/api/engagements', engagementsRouter);
app.use('/api/findings', findingsRouter);
app.use('/api/reports', pdfRouter);
app.use('/api/scanner', scannerRouter);
app.use('/api/finding-templates', findingTemplatesRouter);
app.use('/api/automation', automationRouter);

app.use((err: Error & { statusCode?: number }, _req: Request, res: Response, _next: NextFunction) => {
  console.error(err);
  const status = err.statusCode || 500;
  const message = err.statusCode ? err.message : 'Internal server error';
  res.status(status).json({ message });
});

if (require.main === module) {
  assertJwtSecret();
  const PORT = process.env.PORT || 4000;
  app.listen(PORT, () => {
    console.log(`VulnBoard backend running on port ${PORT}`);
  });
  // Opt-in: either scheduler only starts when its *_ENABLED flag is "true".
  startSchedulers();
}
