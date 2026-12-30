import { useEffect, useState } from 'react';

/** Rotas pelo "#" da URL: o token do link de redefinição fica no navegador e não vai para logs do servidor. */
export function useHashRoute(): string {
  const read = () => window.location.hash.replace(/^#\/?/, '') || 'entrar';
  const [route, setRoute] = useState(read);
  useEffect(() => {
    const on = () => setRoute(read());
    window.addEventListener('hashchange', on);
    return () => window.removeEventListener('hashchange', on);
  }, []);
  return route;
}

export const go = (path: string) => {
  window.location.hash = `#/${path}`;
};
