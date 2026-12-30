const RAGKnowledgePage = () => {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState(null);
  const [ragStatus, setRagStatus] = useState(null);
  const [documents, setDocuments] = useState([]);
  const [showAllDocs, setShowAllDocs] = useState(false);
  const [loading, setLoading] = useState(false);
  const documentCount = ragStatus?.stats?.document_count ?? ragStatus?.stats?.total_chunks ?? documents.length ?? 0;
  const examples = [
    'CrashLoopBackOff',
    'OOMKilled memory limit',
    'ImagePullBackOff',
    'PVC Pending',
    'DNS lookup failing',
    'HPA not scaling',
    'NetworkPolicy denied traffic',
    'ArgoCD OutOfSync',
  ];
  const fallbackDocuments = [
    {title:'Kubernetes Pod Lifecycle', url:'https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/', space:'kubernetes'},
    {title:'Debug Running Pods', url:'https://kubernetes.io/docs/tasks/debug/debug-application/debug-running-pod/', space:'kubernetes'},
    {title:'Debug Init Containers', url:'https://kubernetes.io/docs/tasks/debug/debug-application/debug-init-containers/', space:'kubernetes'},
    {title:'Resource Management for Pods', url:'https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/', space:'kubernetes'},
    {title:'Horizontal Pod Autoscaling', url:'https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale/', space:'kubernetes'},
    {title:'Persistent Volumes', url:'https://kubernetes.io/docs/concepts/storage/persistent-volumes/', space:'kubernetes'},
    {title:'Network Policies', url:'https://kubernetes.io/docs/concepts/services-networking/network-policies/', space:'kubernetes'},
    {title:'DNS for Services and Pods', url:'https://kubernetes.io/docs/concepts/services-networking/dns-pod-service/', space:'kubernetes'},
    {title:'Prometheus Alerting Rules', url:'https://prometheus.io/docs/prometheus/latest/configuration/alerting_rules/', space:'prometheus'},
    {title:'Grafana Loki LogQL', url:'https://grafana.com/docs/loki/latest/logql/', space:'loki'},
    {title:'Argo CD Automated Sync', url:'https://argo-cd.readthedocs.io/en/stable/user-guide/auto_sync/', space:'argocd'},
    {title:'Istio Common Network Problems', url:'https://istio.io/latest/docs/ops/common-problems/network-issues/', space:'istio'},
  ];
  const sourceLabel = url => {
    try { const u = new URL(url); return u.hostname.replace(/^www\./,''); }
    catch { return url || 'Indexed source'; }
  };
  const snippet = text => {
    if(!text) return '';
    return text.length > 170 ? `${text.slice(0, 167)}...` : text;
  };
  const fetchRagStatus = async () => {
    try {
      const res = await fetch(apiUrl('/api/rag/status'));
      setRagStatus(await res.json());
    } catch(e) {}
  };
  const fetchDocuments = async () => {
    try {
      const res = await fetch(apiUrl('/api/rag/documents?limit=120'));
      const data = await res.json();
      setDocuments(data.documents || []);
    } catch(e) {}
  };
  const search = async (nextQuery=query) => {
    const q = nextQuery.trim();
    if(!q) return;
    setQuery(q);
    setLoading(true);
    try {
      const res = await fetch(apiUrl('/api/rag/query'), {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({query:q,k:8})});
      setResults(await res.json());
    } catch(e) { setResults({error:e.message}); }
    setLoading(false);
  };
  useEffect(() => { fetchRagStatus(); fetchDocuments(); }, []);
  const hits = results?.hits || [];
  const sourceDocs = documents.length ? documents : fallbackDocuments;
  const visibleDocuments = showAllDocs ? sourceDocs : sourceDocs.slice(0, 12);
  return (
    <div className="p-6 overflow-auto h-full">
      <h1 className="text-xl font-bold flex items-center gap-2 mb-6"><Icon name="book-open" size={20}/> RAG Knowledge Base</h1>
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
        <div className="card p-4">
          <div className="text-xs text-slate-400 mb-1">Store Status</div>
          <div className={`text-lg font-bold ${ragStatus?.available?'text-emerald-400':'text-amber-400'}`}>{ragStatus?.available?'Available':'Not Initialized'}</div>
        </div>
        <div className="card p-4">
          <div className="text-xs text-slate-400 mb-1">Documents</div>
          <div className="text-lg font-bold text-blue-400">{documentCount}</div>
        </div>
        <div className="card p-4">
          <div className="text-xs text-slate-400 mb-1">Embedding Model</div>
          <div className="text-sm font-medium text-purple-400">{ragStatus?.stats?.model || 'sentence-transformers'}</div>
        </div>
      </div>
      <div className="card p-4 mb-4">
        <div className="flex items-center justify-between gap-3 mb-3">
          <div className="text-sm font-semibold text-slate-200">Semantic Search</div>
          {results && <button onClick={()=>{setResults(null);setQuery('');}} className="btn-ghost text-xs px-3 py-1.5 flex items-center gap-1"><Icon name="x" size={12}/>Clear</button>}
        </div>
        <div className="flex flex-col sm:flex-row gap-2">
          <div className="relative flex-1">
            <Icon name="search" size={15} className="absolute left-3 top-2.5 text-slate-500"/>
            <input value={query} onChange={e=>setQuery(e.target.value)} onKeyDown={e=>e.key==='Enter'&&search()} placeholder="Search symptoms, objects, tools, or errors" className="pl-9 bg-slate-800 border border-slate-600 rounded px-3 py-2 text-sm"/>
          </div>
          <button onClick={()=>search()} disabled={loading || !query.trim()} className="btn btn-sm btn-primary flex items-center justify-center gap-2 min-w-[96px]">
            {loading ? <><Spinner/>Searching</> : <><Icon name="search" size={13}/>Search</>}
          </button>
        </div>
        <div className="flex flex-wrap gap-2 mt-3">
          {examples.map(ex => (
            <button key={ex} onClick={()=>search(ex)} className="text-xs px-2.5 py-1 rounded border border-slate-700 bg-slate-900/40 text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300">{ex}</button>
          ))}
        </div>
      </div>
      {results && (
        <div className="space-y-3 mb-4">
          {results.error && <div className="text-red-400 text-sm">{results.error}</div>}
          {results.message && <div className="text-amber-400 text-sm">{results.message}</div>}
          {!results.error && <div className="text-xs text-slate-400">Showing {hits.length} result{hits.length===1?'':'s'} for <span className="text-slate-200">"{query}"</span></div>}
          {hits.map((h,i) => (
            <div key={i} className="card p-4 hover:border-cyan-500/30 transition-colors">
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2 mb-2">
                <div>
                  {h.url
                    ? <a href={h.url} target="_blank" rel="noreferrer" className="text-sm font-semibold text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1">{h.title||`Result ${i+1}`}<Icon name="external-link" size={12}/></a>
                    : <span className="text-sm font-semibold text-blue-300">{h.title||`Result ${i+1}`}</span>}
                  <div className="text-xs text-slate-500 mt-1">
                    {h.url ? <a href={h.url} target="_blank" rel="noreferrer" className="hover:text-cyan-300">{sourceLabel(h.url)}</a> : 'No source link'}
                    {h.space && <span> - {h.space}</span>}
                  </div>
                </div>
                <span className="text-xs text-slate-500 whitespace-nowrap">Match {Math.round((h.score||0)*100)}%</span>
              </div>
              <div className="text-xs text-slate-300 leading-relaxed">{h.text}</div>
            </div>
          ))}
          {hits.length===0 && <div className="card p-4 text-slate-400 text-sm">No matching documents found. Try CrashLoopBackOff, DNS, PVC, HPA, or NetworkPolicy.</div>}
        </div>
      )}
      <div className="card p-4">
        <div className="flex items-center justify-between gap-3 mb-3">
          <div>
            <div className="text-sm font-semibold text-slate-200">Indexed Linked Documents</div>
            <div className="text-xs text-slate-500">{sourceDocs.length} clickable sources</div>
          </div>
          {sourceDocs.length > 12 && (
            <button onClick={()=>setShowAllDocs(!showAllDocs)} className="btn-ghost text-xs px-3 py-1.5">
              {showAllDocs ? 'Show less' : 'Show all'}
            </button>
          )}
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
          {visibleDocuments.map((doc,i) => (
            <a key={doc.id || `${doc.title}-${i}`} href={doc.url || '#'} target={doc.url ? '_blank' : undefined} rel="noreferrer" className="rounded border border-slate-800 bg-slate-950/30 p-3 hover:border-cyan-500/40 transition-colors">
              <div className="flex items-start justify-between gap-2">
                <div className="text-sm font-semibold text-cyan-300 leading-snug">{doc.title}</div>
                {doc.url && <Icon name="external-link" size={12} className="text-slate-500 mt-0.5 shrink-0"/>}
              </div>
              <div className="text-[11px] text-slate-500 mt-1">{doc.url ? sourceLabel(doc.url) : 'Indexed source'}{doc.space ? ` - ${doc.space}` : ''}</div>
              {doc.text && <div className="text-xs text-slate-400 mt-2 leading-relaxed">{snippet(doc.text)}</div>}
            </a>
          ))}
        </div>
      </div>
    </div>
  );
};
