pub mod http;
use http::{parse_url, request, Response, Url};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub struct Finding { pub severity: &'static str, pub check: &'static str, pub route: String, pub evidence: String, pub fix: &'static str }
fn f(sev:&'static str, check:&'static str, route:&str, ev:String, fix:&'static str)->Finding{
    Finding{severity:sev,check,route:route.to_string(),evidence:ev,fix}}

pub const RESOURCES: &[&str] = &["users","orders","invoices","documents","accounts","customers","tickets","profiles"];
pub const SENSITIVE: &[&str] = &["/api/admin","/api/settings","/api/config","/api/internal","/api/debug"];
pub const CONTEXT: &[&str] = &["/api/me","/api/profile","/api/account","/api/current-user"];

/// Extract a top-level-ish numeric "id" value without a JSON dependency.
pub fn extract_id(body:&str)->Option<String>{
    for key in ["\"id\"","\"user_id\"","\"owner_id\"","\"owner\""] {
        if let Some(pos)=body.find(key){
            let rest=&body[pos+key.len()..];
            if let Some(colon)=rest.find(':'){
                let v=rest[colon+1..].trim_start().trim_start_matches('"');
                let val:String=v.chars().take_while(|c|c.is_ascii_alphanumeric()||*c=='-'||*c=='_').collect();
                if !val.is_empty(){return Some(val);}
            }
        }
    } None
}
pub fn looks_like_record(body:&str)->bool{
    let b=body.trim(); b.starts_with('{') && b.len()>10 && extract_id(b).is_some()
}
/// Sensitive-content patterns. Returns labels only — values are never echoed.
pub fn sensitive_patterns(body:&str)->Vec<&'static str>{
    let mut out=Vec::new(); let low=body.to_lowercase();
    if body.contains("$2a$")||body.contains("$2b$")||body.contains("$2y$"){out.push("bcrypt password hash");}
    if low.contains("$argon2"){out.push("argon2 password hash");}
    if body.contains("-----BEGIN")&&low.contains("private key"){out.push("private key");}
    if low.contains("\"password_hash\"")||low.contains("\"password\""){out.push("password field");}
    if is_jwt(body){out.push("JWT");}
    if (low.contains("api_key")||low.contains("apikey")||low.contains("secret_key"))&&low.contains(':'){out.push("API/secret key field");}
    out
}
pub fn is_jwt(body:&str)->bool{
    body.split(|c:char|!(c.is_ascii_alphanumeric()||c=='-'||c=='_'||c=='.'))
        .any(|t|{let p:Vec<&str>=t.split('.').collect();
            p.len()==3&&p[0].starts_with("eyJ")&&p.iter().all(|x|x.len()>=8)})
}
pub fn verbose_patterns(body:&str)->Vec<&'static str>{
    let low=body.to_lowercase(); let mut out=Vec::new();
    if low.contains("traceback")||low.contains("stack trace")||low.contains("at java.")||low.contains("goroutine "){out.push("stack trace");}
    if low.contains("sql syntax")||low.contains("sqlite3.")||low.contains("psycopg")||low.contains("mysql_fetch"){out.push("database error detail");}
    if low.contains("exception")&&(low.contains("error")||low.contains("trace")){out.push("exception detail");}
    if body.contains("/var/www/")||body.contains("/home/")&&body.contains(".py")||body.contains(":\\\\"){out.push("server file path");}
    out
}
pub fn count_list_items(body:&str)->usize{
    // Rough count of objects in a JSON array response.
    body.matches("\"id\"").count()
}

pub struct Scanner{pub url:Url,pub ids:Vec<String>,pub timeout:Duration,pub delay:Duration,pub requests:usize,pub max_requests:usize,pub last_error:Option<String>}
impl Scanner{
    pub fn new(target:&str,ids:Vec<String>,timeout:Duration,delay:Duration)->Result<Self,String>{
        Ok(Self{url:parse_url(target)?,ids,timeout,delay,requests:0,max_requests:200,last_error:None})}
    fn get(&mut self,path:&str)->Option<Response>{
        if self.requests>=self.max_requests{return None;}
        if self.requests>0&&!self.delay.is_zero(){std::thread::sleep(self.delay);}
        self.requests+=1;
        match request(&self.url,"GET",path,&[],None,self.timeout){Ok(r)=>Some(r),Err(e)=>{self.last_error=Some(e);None}}
    }
    fn analyse(&self,route:&str,r:&Response,out:&mut Vec<Finding>){
        for p in sensitive_patterns(&r.body){
            out.push(f("High","excessive_data_exposure",route,
                format!("GET {route} -> {} contains {p} (value redacted)",r.status),
                "Never return hashes, tokens or secret fields in API responses."));
        }
        if r.status>=400{for p in verbose_patterns(&r.body){
            out.push(f("Medium","verbose_error_disclosure",route,
                format!("GET {route} -> {} discloses {p}",r.status),
                "Return generic errors; log detail server-side only."));
        }}
    }
    pub fn scan(&mut self)->Result<Vec<Finding>,String>{
        // Preflight: any response at all?
        let pre=self.get("/api/users").ok_or_else(||match &self.last_error{Some(e)=>format!("target unreachable: {e}"),None=>"target unreachable".to_string()})?;
        let mut out=Vec::new(); self.analyse("/api/users",&pre,&mut out);
        // BOLA per resource + list/detail gap + unbounded list
        for res in RESOURCES{
            let mut records:Vec<(String,String,String)>=Vec::new(); // id, record-id, body
            for id in self.ids.clone(){
                let route=format!("/api/{res}/{id}");
                if let Some(r)=self.get(&route){
                    self.analyse(&route,&r,&mut out);
                    if r.status==200&&looks_like_record(&r.body){
                        records.push((id.clone(),extract_id(&r.body).unwrap_or_default(),r.body.clone()));
                    }
                }
            }
            let distinct:std::collections::HashSet<&String>=records.iter().map(|x|&x.1).collect();
            if records.len()>=2&&distinct.len()>=2{
                out.push(f("High","bola_idor",&format!("/api/{res}/{{id}}"),
                    format!("distinct records returned unauthenticated for ids {:?}",records.iter().map(|x|&x.0).collect::<Vec<_>>()),
                    "Require authentication and check object ownership on every request."));
            }
            let list_route=format!("/api/{res}");
            if let Some(list)=self.get(&list_route){
                self.analyse(&list_route,&list,&mut out);
                if list.status==200{
                    let n=count_list_items(&list.body);
                    if n>100&&!list.body.to_lowercase().contains("next"){
                        out.push(f("Medium","unbounded_list_enumeration",&list_route,
                            format!("list returned ~{n} records with no pagination marker"),
                            "Paginate lists with a bounded page size and require auth."));
                    }
                    if let Some((_,_,detail))=records.first(){
                        for field in ["password_hash","password","secret","api_key","token"]{
                            if list.body.to_lowercase().contains(&format!("\"{field}\""))
                               &&!detail.to_lowercase().contains(&format!("\"{field}\"")){
                                out.push(f("High","list_detail_field_gap",&list_route,
                                    format!("list exposes '{field}' that detail withholds"),
                                    "Apply the same field filtering to list and detail responses."));
                            }
                        }
                    }
                }
            }
        }
        // Nested BOLA: same child under different parents
        {
            let mut seen:Vec<(String,String)>=Vec::new();
            for parent in self.ids.clone(){
                let route=format!("/api/users/{parent}/orders/1");
                if let Some(r)=self.get(&route){
                    if r.status==200&&looks_like_record(&r.body){
                        seen.push((parent,extract_id(&r.body).unwrap_or_default()));
                    }
                }
            }
            if seen.len()>=2&&seen.iter().all(|x|x.1==seen[0].1){
                out.push(f("High","nested_bola","/api/users/{id}/orders/{orderId}",
                    format!("same child record {} returned under parents {:?}",seen[0].1,seen.iter().map(|x|&x.0).collect::<Vec<_>>()),
                    "Scope nested resources to the authenticated parent owner."));
            }
        }
        // Query-param IDOR
        for (route,param) in [("/api/orders","user_id"),("/api/invoices","user_id"),("/api/documents","owner_id")]{
            let mut bodies:Vec<(String,String)>=Vec::new();
            for id in self.ids.clone(){
                let p=format!("{route}?{param}={id}");
                if let Some(r)=self.get(&p){
                    if r.status==200&&r.body.len()>10&&r.body.contains(&id){bodies.push((id,r.body));}
                }
            }
            if bodies.len()>=2&&bodies[0].1!=bodies[1].1{
                out.push(f("High","query_param_idor",&format!("{route}?{param}="),
                    "changing the reference returns different records unauthenticated".into(),
                    "Authorise query-string object references like path references."));
            }
        }
        // User-context + sensitive endpoints
        for route in CONTEXT{
            if let Some(r)=self.get(route){
                self.analyse(route,&r,&mut out);
                if r.status==200&&looks_like_record(&r.body){
                    out.push(f("High","unauthenticated_user_context",route,
                        format!("user record id {} returned with no credentials",extract_id(&r.body).unwrap_or_default()),
                        "Require authentication for user-context endpoints."));
                }
            }
        }
        for route in SENSITIVE{
            if let Some(r)=self.get(route){
                self.analyse(route,&r,&mut out);
                if r.status==200&&r.body.len()>2{
                    out.push(f("High","broken_authentication",route,
                        format!("sensitive endpoint returned 200 unauthenticated ({} bytes)",r.body.len()),
                        "Require authentication and authorisation on sensitive endpoints."));
                }
            }
        }
        // Dedupe identical check+route+evidence
        out.sort_by(|a,b|sev_rank(a.severity).cmp(&sev_rank(b.severity)).then(a.check.cmp(b.check)));
        out.dedup_by(|a,b|a.check==b.check&&a.route==b.route&&a.evidence==b.evidence);
        Ok(out)
    }
}
pub fn sev_rank(s:&str)->u8{match s{"Critical"=>0,"High"=>1,"Medium"=>2,"Low"=>3,_=>4}}
pub fn to_json(target:&str,findings:&[Finding],requests:usize)->String{
    let mut s=format!("{{\"target\":\"{}\",\"requests\":{},\"finding_count\":{},\"findings\":[",
        http::json_escape(target),requests,findings.len());
    for (i,x) in findings.iter().enumerate(){
        if i>0{s.push(',');}
        s.push_str(&format!("{{\"severity\":\"{}\",\"check\":\"{}\",\"route\":\"{}\",\"evidence\":\"{}\",\"fix\":\"{}\"}}",
            x.severity,x.check,http::json_escape(&x.route),http::json_escape(&x.evidence),http::json_escape(x.fix)));
    }
    s.push_str("]}"); s
}
