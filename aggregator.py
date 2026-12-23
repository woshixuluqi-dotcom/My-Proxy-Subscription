import base64, hashlib, html, ipaddress, json, re, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit, parse_qsl, parse_qs
import yaml

ROOT=Path(__file__).parent
OUT=ROOT/"public"
OUT.mkdir(exist_ok=True)
SCHEMES={"vmess","vless","ss","trojan"}
NETWORKS={"tcp","ws","grpc","httpupgrade"}
UA="Mozilla/5.0 (compatible; MyProxySubscription/2.0)"

def fetch(url, timeout=22):
    headers={"User-Agent":"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0","Accept":"text/html,text/plain,application/yaml,application/json,*/*","Accept-Language":"en-US,en;q=0.9"}
    if "google.com/search" in url: headers["Cookie"]="CONSENT=YES+cb.20220419-08-p0.cs+FX+111"
    req=urllib.request.Request(url,headers=headers)
    with urllib.request.urlopen(req,timeout=timeout) as r:
        return r.read().decode("utf-8","replace")

def decode_b64(s):
    lines=[line for line in s.splitlines() if not line.lstrip().startswith("#")]
    payload="".join(lines)
    compact=re.sub(r"\s+","",payload)+"="*(-len(re.sub(r"\s+","",payload))%4)
    for fn in (base64.b64decode,base64.urlsafe_b64decode):
        try:
            x=fn(compact).decode("utf-8")
            if any(k+"://" in x.lower() for k in SCHEMES) or "proxies:" in x: return x
        except Exception: pass
    return s

def parse_vmess(uri):
    raw=uri[8:]; raw+="="*(-len(raw)%4)
    o=json.loads(base64.urlsafe_b64decode(raw).decode("utf-8-sig"))
    server=str(o.get("add") or o.get("address") or "").strip()
    port=int(o.get("port") or 0); uid=str(o.get("id") or "")
    net=str(o.get("net") or "tcp").lower()
    if not server or not port or not uid: raise ValueError("VMess missing address/port/id")
    if net not in NETWORKS: raise ValueError("unsupported VMess transport "+net)
    return {"type":"vmess","name":str(o.get("ps") or server),"server":server.lower(),"port":port,
      "uuid":uid,"alterId":int(o.get("aid") or 0),"cipher":str(o.get("scy") or "auto"),
      "network":net,"tls":str(o.get("tls") or o.get("security") or "").lower()=="tls",
      "sni":str(o.get("sni") or o.get("servername") or ""),"host":str(o.get("host") or ""),
      "path":str(o.get("path") or ""),"fingerprint":str(o.get("fp") or ""),"alpn":str(o.get("alpn") or ""),"insecure":bool(o.get("skip-cert-verify") or o.get("allowInsecure")),"vmess":o}

def parse_uri(uri):
    uri=uri.strip().strip("'"+'"'+"<>),;]")
    scheme=uri.split(":",1)[0].lower()
    if scheme not in SCHEMES: return None
    if scheme=="vmess": return parse_vmess(uri)
    p=urlsplit(uri)
    if not p.hostname or not p.port: raise ValueError("missing host or port")
    pairs=parse_qsl(p.query,keep_blank_values=True); q={}
    for k,v in pairs: q[k]=v
    net=(q.get("type") or "tcp").lower()
    if net not in NETWORKS: raise ValueError("unsupported "+scheme+" transport "+net)
    sec=(q.get("security") or "").lower()
    n={"type":scheme,"name":unquote(p.fragment) or p.hostname,"server":p.hostname.lower(),"port":int(p.port),
       "network":net,"security":sec,"tls":sec in ("tls","reality"),"sni":q.get("sni") or q.get("peer") or "",
       "host":q.get("host") or "","path":q.get("path") or "","flow":q.get("flow") or "",
       "fingerprint":q.get("fp") or "","alpn":q.get("alpn") or "","insecure":q.get("allowInsecure")=="1" or q.get("insecure")=="1","params":q}
    if scheme=="vless":
        n["uuid"]=unquote(p.username or ""); n["encryption"]=q.get("encryption","none")
        if not n["uuid"]: raise ValueError("VLESS missing UUID")
        if sec=="reality":
            if not q.get("pbk"): raise ValueError("Reality missing public key")
            n["reality-opts"]={"public-key":q["pbk"],"short-id":q.get("sid","")}
    elif scheme=="trojan":
        n["password"]=unquote(p.username or "")
        if not n["password"]: raise ValueError("Trojan missing password")
    else:
        auth=p.netloc.rsplit("@",1)[0]
        if ":" in auth: method,pwd=auth.split(":",1)
        else:
            decoded=base64.urlsafe_b64decode(auth+"="*(-len(auth)%4)).decode()
            method,pwd=decoded.split(":",1)
        n["cipher"]=unquote(method); n["password"]=unquote(pwd)
        n["plugin"]=q.get("plugin","")
        if not n["cipher"] or not n["password"]: raise ValueError("SS missing cipher/password")
    return n

def parse_clash(text):
    d=yaml.safe_load(text)
    if not isinstance(d,dict) or not isinstance(d.get("proxies"),list): return []
    out=[]
    for p in d["proxies"]:
        if not isinstance(p,dict): continue
        t=str(p.get("type","")).lower(); net=str(p.get("network") or "tcp").lower()
        if t not in SCHEMES or net not in NETWORKS: continue
        n={"type":t,"name":str(p.get("name") or p.get("server")),"server":str(p.get("server") or "").lower(),
           "port":int(p.get("port") or 0),"network":net,"tls":bool(p.get("tls") or p.get("servername") or p.get("reality-opts")),
           "sni":str(p.get("servername") or ""),"host":"","path":"","flow": "",
           "fingerprint":str(p.get("client-fingerprint") or ""),"alpn":",".join(p.get("alpn") or []) if isinstance(p.get("alpn"),list) else str(p.get("alpn") or ""),"insecure":bool(p.get("skip-cert-verify"))}
        if not n["server"] or not n["port"]: continue
        if t in ("vmess","vless"): n["uuid"]=str(p.get("uuid") or "")
        if t=="vmess":
            n.update({"alterId":int(p.get("alterId") or 0),"cipher":str(p.get("cipher") or "auto")})
        elif t=="vless":
            n["flow"]=str(p.get("flow") or ""); n["encryption"]="none"
            ro=p.get("reality-opts") or {}
            n["security"]="reality" if ro else ("tls" if n["tls"] else "none")
            n["params"]={"security":n["security"],"type":net,"sni":n["sni"]}
            if ro:
                n["reality-opts"]={"public-key":ro.get("public-key",""),"short-id":ro.get("short-id","")}
                n["params"].update({"pbk":ro.get("public-key",""),"sid":ro.get("short-id","")})
                if ro.get("spider-x"): n["params"]["spx"]=ro["spider-x"]
            if n["fingerprint"]: n["params"]["fp"]=n["fingerprint"]
            if n["alpn"]: n["params"]["alpn"]=n["alpn"]
        elif t=="trojan": n["password"]=str(p.get("password") or "")
        else:
            n["cipher"]=str(p.get("cipher") or ""); n["password"]=str(p.get("password") or "")
            if p.get("plugin"): n["plugin"]=str(p["plugin"])
            if p.get("plugin-opts"): n["plugin-opts"]=p["plugin-opts"]
        if net=="ws":
            w=p.get("ws-opts") or {}; n["path"]=str(w.get("path") or "/")
            n["host"]=str((w.get("headers") or {}).get("Host") or "")
        if net=="grpc": n["serviceName"]=str((p.get("grpc-opts") or {}).get("grpc-service-name") or "")
        out.append(n)
    return out

def parse_payload(body, fmt="auto"):
    body=html.unescape(body).replace("\\/", "/").replace("\\u0026", "&")
    if fmt in ("base64","auto"): body=decode_b64(body)
    if "proxies:" in body: return parse_clash(body)
    found=[]
    for token in re.findall(r"(?i)(?:vmess|vless|ss|trojan)://[^\s<>\x22\x27]+",body):
        try:
            n=parse_uri(token)
            if n: found.append(n)
        except Exception: pass
    return found

def is_public_link(url):
    try:
        p=urlsplit(url)
        if p.scheme not in ("http","https") or not p.hostname: return False
        host=p.hostname.lower()
        if host in {"localhost","metadata.google.internal"} or host.endswith((".local",".internal",".localhost")): return False
        if any(host==x or host.endswith("."+x) for x in ("youtube.com","youtube-nocookie.com","youtu.be","google.com","google.de","facebook.com","instagram.com","tiktok.com","twitter.com","x.com","discord.com","discord.gg")): return False
        try:
            ip=ipaddress.ip_address(host)
            if not ip.is_global: return False
        except ValueError:
            pass
        return True
    except Exception:
        return False

def normalize_public_link(url):
    p=urlsplit(url)
    if p.hostname and p.hostname.lower()=="t.me" and p.path and not p.path.startswith(("/s/","/+","/joinchat/")):
        return p._replace(path="/s"+p.path).geturl()
    return url

def get_source_nodes(src):
    platform=src.get("platform","").lower()
    url=src["url"]
    if platform=="youtube":
        video_ids=parse_qs(urlsplit(url).query).get("v",[])
        query=url.split(":",1)[1] if ":" in url else url
        instances=["https://invidious.nerdvpn.de","https://yt.chocolatemoo53.com",
                   "https://invidious.tiekoetter.com","https://inv.nadeko.net"]
        last_error="no reachable public video metadata API"
        if video_ids:
            for host in ("https://www.youtube.com/embed/","https://www.youtube-nocookie.com/embed/"):
                try:
                    page=fetch(host+video_ids[0],timeout=12)
                    match=re.search(r'"shortDescription":"((?:\\.|[^"\\])*)"',page)
                    if match:
                        desc=json.loads('"'+match.group(1)+'"')
                        found=parse_payload(desc)
                        links=re.findall(r"https?://[^\s<>\x22\x27]+",desc)
                        for link in links[:4]:
                            link=normalize_public_link(html.unescape(link).rstrip(".,);]"))
                            if is_public_link(link):
                                try: found.extend(parse_payload(fetch(link,timeout=12)))
                                except Exception: pass
                        if found: return found
                except Exception as e:
                    last_error=str(e)[:240]
        def extract_description(desc):
            found=parse_payload(desc)
            links=re.findall(r"https?://[^\s<>\x22\x27]+",desc)
            for link in links[:4]:
                link=normalize_public_link(html.unescape(link).rstrip(".,);]"))
                if is_public_link(link):
                    try: found.extend(parse_payload(fetch(link,timeout=12)))
                    except Exception: pass
            return found
        for base in instances:
            try:
                if video_ids:
                    detail=json.loads(fetch(base+"/api/v1/videos/"+video_ids[0],timeout=9))
                    return extract_description(detail.get("description") or detail.get("descriptionHtml") or "")
                search_url=base+"/api/v1/search?q="+quote(query,safe="")+"&type=video"
                results=json.loads(fetch(search_url,timeout=9))
                found=[]
                videos=[x for x in results if x.get("type")=="video" and x.get("videoId")][:2]
                for item in videos:
                    detail=json.loads(fetch(base+"/api/v1/videos/"+item["videoId"],timeout=9))
                    found.extend(extract_description(detail.get("description") or detail.get("descriptionHtml") or ""))
                return found
            except Exception as e:
                last_error=str(e)[:240]
        # Fallback to public Piped API.
        for base in ("https://pipedapi.kavin.rocks","https://pipedapi.leptons.xyz","https://pipedapi.nosebs.ru"):
            try:
                if video_ids:
                    detail=json.loads(fetch(base+"/streams/"+video_ids[0],timeout=9))
                    return extract_description(detail.get("description") or "")
                search=json.loads(fetch(base+"/search?q="+quote(query,safe="")+"&filter=videos",timeout=9))
                found=[]
                for item in (search.get("items") or [])[:2]:
                    vid=item.get("url","").split("v=",1)[-1].split("&",1)[0]
                    if not vid: continue
                    detail=json.loads(fetch(base+"/streams/"+vid,timeout=9))
                    found.extend(extract_description(detail.get("description") or ""))
                return found
            except Exception as e:
                last_error=str(e)[:240]
        raise RuntimeError("YouTube description discovery failed: "+last_error)
    body=html.unescape(fetch(url,timeout=15 if platform=='google' else 22))
    if platform=="google":
        found=parse_payload(body)
        links=re.findall(r'href=["\']([^"\']+)["\']',body)
        visited=set()
        for link in links:
            link=html.unescape(link)
            if link.startswith("/url?"):
                qs=parse_qs(urlsplit(link).query)
                q=qs.get("q") or qs.get("url") or []
                link=q[0] if q else ""
            elif "google.com/url?" in link:
                qs=parse_qs(urlsplit(link).query)
                q=qs.get("q") or qs.get("url") or []
                link=q[0] if q else ""
            if not link.startswith("http") or link in visited: continue
            link=normalize_public_link(link)
            if not is_public_link(link): continue
            if "github.com/" in link and "/blob/" in link:
                link=link.replace("https://github.com/","https://raw.githubusercontent.com/",1).replace("/blob/","/",1)
            visited.add(link)
            try: found.extend(parse_payload(fetch(link)))
            except Exception: pass
            if len(visited)>=2: break
        return found
    return parse_payload(body,src.get("format","auto").lower())

def fingerprint(n):
    if n["type"]=="vmess":
        o=dict(n.get("vmess") or {}); o.pop("ps",None); material={"type":"vmess","config":o}
    else: material={k:v for k,v in n.items() if k not in ("name","vmess")}
    raw=json.dumps(material,sort_keys=True,ensure_ascii=False,separators=(",",":"))
    return hashlib.sha256(raw.encode()).hexdigest()

def uri_host(host):
    host=str(host)
    if ":" in host and not host.startswith("["):
        return "["+host+"]"
    return host

def make_uri(n):
    if n["type"]=="vmess":
        o=dict(n.get("vmess") or {})
        if not o:
            o={"v":"2","ps":n["name"],"add":n["server"],"port":str(n["port"]),
               "id":n.get("uuid",""),"aid":str(n.get("alterId",0)),"scy":n.get("cipher","auto"),
               "net":n.get("network","tcp"),"type":"none","tls":"tls" if n.get("tls") else "",
               "host":n.get("host",""),"path":n.get("path",""),"sni":n.get("sni","")}
            if n.get("fingerprint"): o["fp"]=n["fingerprint"]
            if n.get("alpn"): o["alpn"]=n["alpn"]
            if n.get("insecure"): o["skip-cert-verify"]=True
        o["ps"]=n["name"]
        b=base64.urlsafe_b64encode(json.dumps(o,ensure_ascii=False,separators=(",",":")).encode()).decode().rstrip("=")
        return "vmess://"+b
    if n["type"]=="ss":
        auth=base64.urlsafe_b64encode((n["cipher"]+":"+n["password"]).encode()).decode().rstrip("=")
        u=f"ss://{auth}@{uri_host(n['server'])}:{n['port']}"
        if n.get("plugin"): u+="?plugin="+quote(n["plugin"],safe="=;:/")
        return u+"#"+quote(n["name"],safe="")
    q=dict(n.get("params") or {})
    if not q:
        q={"security":n.get("security","tls" if n.get("tls") else "none"),"type":n.get("network","tcp"),
           "encryption":n.get("encryption","none")}
        for k,v in (("sni",n.get("sni")),("host",n.get("host")),("path",n.get("path")),("flow",n.get("flow")),("fp",n.get("fingerprint"))):
            if v: q[k]=v
        ro=n.get("reality-opts") or {}
        if ro.get("public-key"): q["pbk"]=ro["public-key"]
        if ro.get("short-id"): q["sid"]=ro["short-id"]
    query="&".join(quote(k,safe="")+"="+quote(str(v),safe="") for k,v in q.items())
    if n["type"]=="trojan":
        return f"trojan://{quote(n['password'],safe='')}@{uri_host(n['server'])}:{n['port']}"+("?"+query if query else "")+"#"+quote(n["name"],safe="")
    return f"vless://{quote(n.get('uuid',''),safe='')}@{uri_host(n['server'])}:{n['port']}?{query}#"+quote(n["name"],safe="")

def to_clash(n):
    t=n["type"]; net=n.get("network","tcp")
    p={"name":n["name"],"type":t,"server":n["server"],"port":n["port"]}
    if t in ("vmess","vless"): p["uuid"]=n.get("uuid","")
    if t=="vmess": p.update({"alterId":n.get("alterId",0),"cipher":n.get("cipher","auto"),"tls":n.get("tls",False),"network":net})
    elif t=="vless":
        p.update({"tls":n.get("tls",False),"network":net,"encryption":n.get("encryption","none")})
        if n.get("flow"): p["flow"]=n["flow"]
        if n.get("security")=="reality" or n.get("reality-opts"):
            ro=n.get("reality-opts") or {}; p["tls"]=True
            p["reality-opts"]={"public-key":ro.get("public-key",""),"short-id":ro.get("short-id","")}
            if (n.get("params") or {}).get("spx"): p["reality-opts"]["spider-x"]=(n.get("params") or {})["spx"]
    elif t=="trojan": p.update({"password":n.get("password",""),"network":net})
    else:
        p.update({"cipher":n.get("cipher",""),"password":n.get("password","")})
        if n.get("plugin"): p["plugin"]=n["plugin"]
        if n.get("plugin-opts"): p["plugin-opts"]=n["plugin-opts"]
    if n.get("sni"): p["servername"]=n["sni"]
    if n.get("insecure"): p["skip-cert-verify"]=True
    if n.get("fingerprint"): p["client-fingerprint"]=n["fingerprint"]
    alpn=n.get("alpn") or (n.get("params") or {}).get("alpn")
    if alpn: p["alpn"]=[x.strip() for x in alpn.split(",") if x.strip()] if isinstance(alpn,str) else alpn
    if net=="ws": p["ws-opts"]={"path":n.get("path") or "/","headers":{"Host":n.get("host") or n.get("sni") or n["server"]}}
    elif net=="grpc": p["grpc-opts"]={"grpc-service-name":n.get("serviceName") or (n.get("params") or {}).get("serviceName","")}
    elif net=="httpupgrade": p["http-upgrade-opts"]={"path":n.get("path") or "/","headers":{"Host":n.get("host") or n["server"]}}
    return p

def main():
    cfg=json.loads((ROOT/"config/sources.json").read_text(encoding="utf-8"))
    byfp={}; stats=[]; errors=[]
    enabled=[s for s in cfg.get("sources",[]) if s.get("enabled") and s.get("url")]
    results={}
    with ThreadPoolExecutor(max_workers=12) as pool:
        futures={pool.submit(get_source_nodes,src):i for i,src in enumerate(enabled)}
        for future in as_completed(futures):
            i=futures[future]; src=enabled[i]
            try: results[i]=(get_source_nodes_result:=future.result(),None)
            except Exception as e: results[i]=([],str(e)[:240])
    for i,src in enumerate(enabled):
        parsed,error=results.get(i,([], "source worker did not return"))
        if error:
            errors.append({"source":src["name"],"error":error})
            stats.append({"platform":src.get("platform","Other"),"source":src["name"],"nodes_parsed":0,"status":"error"})
        else:
            for n in parsed: byfp.setdefault(fingerprint(n),n)
            stats.append({"platform":src.get("platform","Other"),"source":src["name"],"nodes_parsed":len(parsed),"status":"ok" if parsed else "empty"})
    nodes=list(byfp.values())
    if not nodes: raise SystemExit("No compatible nodes parsed; refusing empty publication.")
    name_counts={}
    for n in nodes:
        base=re.sub(r"[\r\n]+"," ",n.get("name") or n["server"]).strip()[:100] or n["server"]
        name_counts[base]=name_counts.get(base,0)+1
        n["name"]=base if name_counts[base]==1 else f"{base} ({name_counts[base]})"
    raw="\n".join(make_uri(n) for n in nodes)+"\n"
    proxies=[to_clash(n) for n in nodes]
    clash={"mixed-port":7890,"allow-lan":False,"mode":"rule","log-level":"warning","proxies":proxies,
           "proxy-groups":[{"name":"AUTO","type":"select","proxies":[p["name"] for p in proxies]}],"rules":["MATCH,AUTO"]}
    clash_text=yaml.safe_dump(clash,allow_unicode=True,sort_keys=False)
    for line in raw.splitlines():
        if line: parse_uri(line)
    loaded=yaml.safe_load(clash_text)
    if len(loaded.get("proxies",[]))!=len(nodes) or len({p["name"] for p in loaded["proxies"]})!=len(nodes):
        raise RuntimeError("Clash YAML validation failed")
    (OUT/"v2ray.txt").write_text(base64.b64encode(raw.encode()).decode()+"\n",encoding="utf-8")
    (OUT/"v2ray-raw.txt").write_text(raw,encoding="utf-8")
    (OUT/"clash.yaml").write_text(clash_text,encoding="utf-8")
    summary={}
    for s in stats:
        x=summary.setdefault(s["platform"],{"sources":0,"nodes_parsed":0,"errors":0})
        x["sources"]+=1; x["nodes_parsed"]+=s["nodes_parsed"]; x["errors"]+=int(s["status"]=="error")
    report={"unique_nodes":len(nodes),"sources_configured":len(stats),"source_summary":summary,"sources":stats,"errors":errors,
      "protocols":{k:sum(n["type"]==k for n in nodes) for k in sorted(SCHEMES)},
      "generated_utc":datetime.now(timezone.utc).isoformat(),
      "validation":{"v2ray_uri_roundtrip":True,"clash_yaml_parse":True,"unique_clash_names":True,"speed_test_performed":False}}
    (OUT/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    (OUT/"index.html").write_text(f'<!doctype html><meta charset="utf-8"><title>My Proxy Subscription</title><h1>My Proxy Subscription</h1><p>Unique compatible nodes: {len(nodes)}</p><ul><li><a href="v2ray.txt">v2rayN Base64</a></li><li><a href="v2ray-raw.txt">Raw V2Ray links</a></li><li><a href="clash.yaml">Clash/Mihomo</a></li><li><a href="report.json">Report</a></li></ul>',encoding="utf-8")
    print(json.dumps({"unique_nodes":len(nodes),"sources":stats,"errors":errors},ensure_ascii=False))

if __name__=="__main__": main()
