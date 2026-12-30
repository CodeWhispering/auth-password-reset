import { useState } from 'react';
import { ApiError } from './api';

/** Estado de um formulário: enviando, erro geral e erros por campo vindos da API. */
export function useSubmit() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [fields, setFields] = useState<Record<string, string>>({});
  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setError(null);
    setFields({});
    try {
      await fn();
    } catch (e) {
      const err = e as ApiError;
      if (err.details && err.status !== 429) setFields(err.details);
      if (!err.details || err.status === 429 || Object.keys(err.details).length === 0) setError(err.message);
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, fields, run, setError, setFields };
}
