import { useState, useEffect } from 'react';
import { APP_CONFIG } from '../config';
import { saveRecentCert } from '../utils/recentCerts';

export const useCertificateData = (certId) => {
  const [certUser, setCertUser] = useState(null);
  const [error, setError] = useState(null);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    const controller = new AbortController();

    const fetchData = async () => {
      if (!certId || !/^\d+$/.test(String(certId))) {
        setIsLoading(false);
        setError("NO_ID_PROVIDED");
        return;
      }

      setIsLoading(true);
      setError(null);
      setCertUser(null);

      try {
        const urlParams = new URLSearchParams(window.location.search);
        const isFresh = urlParams.get('fresh') === 'true';
        let data = null;

        if (isFresh) {
          try {
            // Read through the Worker (no CDN cache) so a new certificate
            // shows up right after the redirect.
            const certUrl = `${APP_CONFIG.worker.baseUrl}/cert?id=${encodeURIComponent(certId)}`;
            const certResponse = await fetch(certUrl, { signal: controller.signal, cache: 'no-store' });
            if (certResponse.ok) {
              data = await certResponse.json();
              if (data && String(data.id) === String(certId)) {
                window.history.replaceState(null, '', `?id=${certId}`);
              } else {
                data = null;
              }
            }
          } catch (e) {
            if (e.name === 'AbortError') return;
          }
        }

        if (!data) {
          const rawUrl = `https://raw.githubusercontent.com/${APP_CONFIG.github.owner}/${APP_CONFIG.github.repo}/${APP_CONFIG.github.branch}/certs/${certId}.json?t=${Date.now()}`;
          const rawResponse = await fetch(rawUrl, { signal: controller.signal });
          if (!rawResponse.ok) {
            throw new Error(rawResponse.status === 404 ? "IDENTITY_NOT_FOUND" : "SERVER_ERROR");
          }
          data = await rawResponse.json();
          if (!data || String(data.id) !== String(certId)) {
            throw new Error("IDENTITY_MISMATCH");
          }
        }

        if (!controller.signal.aborted) {
          saveRecentCert(data);
          setCertUser(data);
        }
      } catch (e) {
        if (e.name !== 'AbortError') {
          setError(e.message);
        }
      } finally {
        if (!controller.signal.aborted) {
          setIsLoading(false);
        }
      }
    };

    fetchData();

    return () => controller.abort();
  }, [certId]);

  return { certUser, error, isLoading };
};