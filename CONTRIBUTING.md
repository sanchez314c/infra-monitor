# Contributing

## Development Setup

```bash
git clone <repo-url>
cd infra-monitor
npm install
npm run dev
```

The dev server runs with hot-reload via tsx watch mode.

## Code Style

- TypeScript strict mode
- ESM imports (no CommonJS)
- No frameworks in frontend (vanilla JS)

## Testing

```bash
npm test
```

## Pull Requests

1. Fork and create a feature branch
2. Write tests for new functionality
3. Ensure `npm run build` passes with zero errors
4. Submit PR with a clear description of what changed and why
