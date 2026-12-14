"""Extract job timings from GitHub API and normalize local scanner reports."""
import argparse, csv, json, os, urllib.request
from datetime import datetime
from pathlib import Path

def seconds(start, end):
    if not start or not end: return None
    return (datetime.fromisoformat(end.replace('Z','+00:00'))-datetime.fromisoformat(start.replace('Z','+00:00'))).total_seconds()

def timing_rows(data):
    for job in data['jobs']:
        for step in [None, *job.get('steps',[])]:
            item = step or job
            yield {'job':job['name'],'step':step['name'] if step else '', 'conclusion':item.get('conclusion'), 'seconds':seconds(item.get('started_at'),item.get('completed_at'))}

def findings(tool, doc):
    if tool == 'trivy':
        if 'Results' not in doc: raise ValueError('Invalid Trivy report')
        for result in doc.get('Results') or []:
            for v in result.get('Vulnerabilities') or []:
                yield (v['VulnerabilityID'],v.get('Severity','UNKNOWN'),v.get('PkgName',''),v.get('InstalledVersion',''),v.get('FixedVersion',''),result.get('Target',''))
    elif tool == 'grype':
        for m in doc['matches']:
            v,p=m['vulnerability'],m['artifact']
            yield (v['id'],v.get('severity','UNKNOWN'),p.get('name',''),p.get('version',''),';'.join(v.get('fix',{}).get('versions') or []),'')
    elif tool in ('semgrep','codeql'):
        for run in doc['runs']:
            for r in run.get('results',[]):
                locs=r.get('locations') or [{}]; loc=locs[0].get('physicalLocation',{})
                yield (r.get('ruleId','UNKNOWN'),r.get('level','UNKNOWN'),'','','',loc.get('artifactLocation',{}).get('uri','')+':'+str(loc.get('region',{}).get('startLine','')))
    elif tool == 'zap':
        for site in doc['site']:
            for a in site.get('alerts',[]):
                yield (str(a['pluginid']),str(a.get('riskcode','UNKNOWN')),'','','',site.get('@name',''))
    else: raise ValueError(tool)

def jaccard(a,b):
    a={x.upper() for x in a if x.upper().startswith('CVE-')}; b={x.upper() for x in b if x.upper().startswith('CVE-')}
    return len(a&b)/len(a|b) if a|b else None

def fetch_jobs(repo,run_id,attempt):
    jobs=[]; page=1
    while True:
        url=f'https://api.github.com/repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100&page={page}'
        headers={'Accept':'application/vnd.github+json','User-Agent':'devsecops-research'}
        if os.getenv('GH_TOKEN'): headers['Authorization']='Bearer '+os.environ['GH_TOKEN']
        with urllib.request.urlopen(urllib.request.Request(url,headers=headers),timeout=30) as res: batch=json.load(res)['jobs']
        jobs.extend(batch)
        if len(batch)<100: return {'jobs':jobs}
        page+=1

def write(path, fields, rows):
    with open(path,'w',newline='',encoding='utf-8') as f:
        w=csv.writer(f);w.writerow(fields);w.writerows(rows)

def main():
    p=argparse.ArgumentParser(); p.add_argument('--repo',required=True);p.add_argument('--run-id',required=True);p.add_argument('--attempt',type=int,default=1);p.add_argument('--commit',required=True);p.add_argument('--condition',choices=['cold','cached'],required=True);p.add_argument('--reports',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--jobs-json',type=Path)
    a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True); meta=[a.repo,a.commit,a.run_id,a.attempt,a.condition]
    jobs=json.loads(a.jobs_json.read_text()) if a.jobs_json else fetch_jobs(a.repo,a.run_id,a.attempt)
    write(a.out/'timings.csv',['repository','commit','run_id','attempt','condition','job','step','conclusion','seconds'],[meta+[r[k] for k in ['job','step','conclusion','seconds']] for r in timing_rows(jobs)])
    rows=[]; status=[]
    for tool,ext in [('trivy','json'),('grype','json'),('semgrep','sarif'),('codeql','sarif'),('zap','json')]:
        file=a.reports/f'{tool}.{ext}'
        if not file.exists(): status.append(meta+[tool,'missing','']);continue
        try:
            parsed=list(findings(tool,json.loads(file.read_text(encoding='utf-8')))); rows.extend(meta+[tool,*r] for r in parsed);status.append(meta+[tool,'parsed',len(parsed)])
        except (ValueError,KeyError,TypeError) as e: status.append(meta+[tool,'invalid','']);print(tool,e)
    write(a.out/'findings.csv',['repository','commit','run_id','attempt','condition','tool','finding_id','native_severity','package','installed_version','fixed_version','location'],rows)
    write(a.out/'report_status.csv',['repository','commit','run_id','attempt','condition','tool','status','count'],status)
if __name__=='__main__': main()
