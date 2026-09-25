import sys; sys.path.insert(0,'/app')
from triage_agent.indexer import IndexerClient
from triage_agent.enrichment import SOURCE_FIELDS
from triage_agent.summarize import summarize, render_line
ix=IndexerClient()
rules=sys.argv[1].split(','); n=int(sys.argv[2])
for rid in rules:
    r=ix.search({'size':n,'sort':[{'@timestamp':'desc'}],'_source':SOURCE_FIELDS,'query':{'bool':{'filter':[{'term':{'agent.name':'win11-lab01'}},{'term':{'rule.id':rid}}]}}})
    for h in r['hits']['hits']: print(render_line(summarize(h['_source']))[:420])
