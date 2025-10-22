#iterative_domain_resolver.py
from dnslib import DNSRecord, DNSHeader, DNSBuffer, DNSQuestion, RR, QTYPE, RCODE
from socket import socket, SOCK_DGRAM, AF_INET, timeout
from pprint import pprint 

#ANSI COLORS
RESET = '\033[0m'
RED = '\033[91m'
ORANGE = '\033[38;5;166m'
YELLOW = '\033[33m'
GREEN = '\033[32m]'
BLUE = '\033[34m'

ROOT_SERVERS = [
    "198.41.0.4",
    "192.33.4.12",    
    "199.7.91.13",
    "192.203.230.10",
    "192.5.5.241",
    "192.112.36.4",
    "198.97.190.53",
    "192.36.148.17",
    "192.58.128.30",
    "193.0.14.129",
    "199.7.83.42",
    "202.12.27.33",
    "170.247.170.2"

]
DNS_PORT=53

class DNSCache:

    def __init__(self):
        self.cache = {}

    def list_cache(self) -> None:
        for i, (k, v) in enumerate(self.cache.items(), start=1):
            print(f"{i}. {k} -> {v}")
        
    def clear(self) -> None:
        print("[Cache.clear]")
        self.cache = {}

    def remove(self, N:int) -> None:        
        print(f"[Cache.remove({N})]")
        keys = list(self.cache.keys())
        if N < 1 or N > len(keys):
            raise ValueError(f"Invalid N in remove(N): {N} (valid range 1–{len(keys)})")
        rmd = keys[N - 1]
        del self.cache[rmd]
        print(f"Removed: {rmd}")

    def _add_entry(self, DN, IPs):
        if DN not in self.cache:
            self.cache[DN] = []
        for ip in IPs:
            if ip not in self.cache[DN]:
                self.cache[DN].append(ip)

    def _check_for_entry(self, entry, rl):
        if entry in self.cache and self.cache[entry]:
            return self.cache[entry], 3 
        
        elif (auth_query := ".".join(entry.split(".")[-2:])) in self.cache and rl <2 and self.cache[auth_query]:
            return self.cache[auth_query], 2
        
        elif (tld_query := entry.split(".")[-1]) in self.cache and rl <1 and self.cache[tld_query]:
            return self.cache[tld_query], 1
        
        else:
            return None

###Starter get_dns_record function#########
def get_dns_record(udp_socket, domain:str, parent_server: str, record_type):

    q = DNSRecord.question(domain, qtype = record_type)
    q.header.rd = 0   # Recursion Desired?  NO
    udp_socket.sendto(q.pack(), (parent_server, DNS_PORT)) #Senq Qeury to ipv4 on port
    pkt, src = udp_socket.recvfrom(8192)
    src_ip, src_port = src #sanity check
    
    buff = DNSBuffer(pkt)

    header = DNSHeader.parse(buff)

    # sanity check, warn if response didn't come from who we asked
    if src_ip != parent_server:
        print(f"[warn] Response came from {src_ip}, not {parent_server} (possible DNS interception/forwarder).")

    if q.header.id != header.id:
        print("Unmatched transaction")
        return

    if header.rcode != RCODE.NOERROR:
        print("Query failed")
        return

    # Parse the question section #2
    q = [DNSQuestion.parse(buff) for _ in range(header.q)]
    # Parse the answer secition #3
    a = [RR.parse(buff) for _ in range(header.a)]
    #parse auth section #4
    auth = [RR.parse(buff) for _ in range (header.auth)]
    #parse additional section #5
    addl = [RR.parse(buff) for _ in range(header.ar)]

    resp_msg = {
        "header": header,
        "src_ip":src_ip,
        "questions": q,
        "answers": a,
        "authority": auth,
        "additional": addl
    }
    return resp_msg

class Resolver:
    def __init__(self, sock, cache):
        self.sock = sock
        self.cache =cache
    ################################
    #resolve() helpers
    @staticmethod
    def rr_name(rr) -> str:
        return str(rr.rname).rstrip('.')
    
    @staticmethod
    def rr_addr(rr) -> str:
        return rr.rdata.toZone().strip() #TODO: toZone?
   
    @staticmethod
    def rr_target(rr) -> str:
        # for CNAME/NS, the right-hand side is a domain name #TODO? 
        return str(rr.rdata.label).rstrip('.')
  
    ################################


    def query_for_RRs(self, query, queryable_server_space, qtype):
        for ns in queryable_server_space:
            try:
                resp = get_dns_record(self.sock, query, ns, qtype)
            except timeout:
                print(f"A Socket operation timed-out while consulting Namespace: \"{ns}\".")
                continue
            else:
                return resp , f"{ns}"
    
    def resolve(self, qname): 
        current_target = qname 
        current_ns_list = None 
        resolve_level = 0 # 0 = ask root for TLD, 1 = ask TLD for auth, 2 = ask AUTH for A_ips 
        OOB_stack = [] 
       
        while True: #keep resolving auth NS 
            answered_by = None

            #Cache Lookup 
            cache_hit = self.cache._check_for_entry(current_target, resolve_level)
            
            if cache_hit is not None:
                cache_resp, cache_level = cache_hit
                answered_by_cache = True
            else:
                cache_resp, cache_level = None, None
                answered_by_cache = False

            #FINAL Cache Answer
            #Short circuit if cache already has answers
            if answered_by_cache and cache_level == 3:
                A_ips = cache_resp  # cached final answer for current_target
                current_ns_list = A_ips
                print(GREEN + f"Domain Name {current_target} resovled to:" + RESET)
                for ip in A_ips:
                    print(GREEN + f" \tIP address: {ip}" + RESET + f" (obtained from Cache Entry: {current_target})")

                if OOB_stack: #Resolved NS of AUTH to IP 
                    parent_qname, _ = OOB_stack.pop()
                    current_ns_list = A_ips
                    current_target = parent_qname 
                    resolve_level=2
                    continue 

                print("Retuning A_IPs from Cache") 
                return A_ips 


            tld_query = current_target.split(".")[-1] #e.g. qname.domain.qeury.com -> com 
            auth_query = ".".join(current_target.split(".")[-2:]) #e.g. qname.domain.query.com -> query.com 
           
            match resolve_level: 
                case 0: #ask for TLD's from ROOT 
                    query = tld_query
                    print(RED + f"Asking for tld_query: {tld_query}" +RESET +f" from ROOT_SERVERS: \n{ROOT_SERVERS}\n" ) 
                    if answered_by_cache and cache_level == 1:  
                        current_ns_list = cache_resp
                        print(RED + f"Cache Resolved Query: \"{query}\"  to:"+ RESET) 
                        for ip in cache_resp:
                            print(GREEN+f" \tIP address: {ip}"+ RESET+f" (obtained from Cache Entry: {query})") 
                        resolve_level=1 
                        continue
                    else:
                        resp, answered_by = self.query_for_RRs(tld_query, ROOT_SERVERS, "NS")

                case 1: # ask TLDS for zone auth ns 
                    query = auth_query
                    print(ORANGE + f"Asking for Zone of: {auth_query}"+ RESET + f" from TLD_list: \n{current_ns_list}\n") 
                    if answered_by_cache and cache_level ==2:
                        current_ns_list = cache_resp
                        print(ORANGE + f"Cache Resolved Query: \"{query}\"  to:"+ RESET) 
                        for ip in cache_resp: 
                            print(GREEN+f" \tIP address: {ip}"+ RESET+f" (obtained from Cache Entry: {query})") 
                        resolve_level = 2 
                        continue
                    else:
                        resp, answered_by = self.query_for_RRs(auth_query, current_ns_list, "NS") 


                case 2: #ask auth for A's 
                    query = current_target
                    if not current_ns_list: # we shouldn't be here 
                        resolve_level = 1 
                        continue 
                    print(YELLOW + f"Asking for IP of {current_target}"+RESET+f" from AUTH_list: \n{current_ns_list}\n") 
                    if answered_by_cache and cache_level ==2:
                        current_ns_list = cache_resp
                        print(YELLOW + f"Cache Resolved Query: \"{query}\"  to:"+ RESET) 
                        for ip in cache_resp: 
                            print(GREEN+f" \tIP address: {ip}"+ RESET+f" (obtained from Cache Entry:{query})") 
                            #Dont conitnue and just move onto query
                        resp, answered_by = self.query_for_RRs(current_target, current_ns_list, "A") 
                    else:
                        resp, answered_by = self.query_for_RRs(current_target, current_ns_list, "A") 
              
            resp_answers = resp["answers"] 
            resp_authority = resp["authority"] 
            resp_additional = resp["additional"] 


            #Handle Type A #################################### 
            #if there are A RRs 
            if A_ips:= [Resolver.rr_addr(rr) for rr in resp_answers if rr.rtype == QTYPE.A and Resolver.rr_name(rr) == current_target]:
                #List of all Ip's from Type A RR's 
                print(GREEN + f"Domain Name {current_target} resovled to:"+ RESET) 
                for ip in A_ips: 
                    print(GREEN+f" \tIP address: {ip}"+ RESET+f" (obtained from authoritative at: {answered_by})") 
                
                self.cache._add_entry(current_target, A_ips)
                
                if OOB_stack: #Resolved NS of AUTH to IP 
                    parent_qname, _ = OOB_stack.pop()
                    current_ns_list = A_ips 
                    current_target = parent_qname 
                    resolve_level = 2 
                    continue 

                if resolve_level<2: resolve_level +=1 
                print("Retuning A_IPs") 
                return A_ips 
            
            ############Handle Type CNAME #################################### 
            #If there are CNAME RRs 
            if cname_rrs := [rr for rr in resp_answers if rr.rtype == QTYPE.CNAME and Resolver.rr_name(rr) == current_target]:
                #List of all type CNAME RR's 
                print(BLUE + f"Alias: {current_target} is an alias of {Resolver.rr_target(cname_rrs[0])}"+ RESET) 
                
                current_target = Resolver.rr_target(cname_rrs[0]) 
                current_ns_list = None 
                resolve_level = 0 
                continue 
            
            #Handle Type NS #################################### 
            if ns_names := [Resolver.rr_target(rr) for rr in (resp_answers + resp_authority) if rr.rtype == QTYPE.NS]:
                #if intermeds exist: 
                if intermed_ips := [Resolver.rr_addr(rr) for rr in resp_additional if rr.rtype == QTYPE.A and Resolver.rr_name(rr) in ns_names]: 
                    current_ns_list = intermed_ips 
                    # print(f"current_ns_list updated to:") 
                    # pprint(current_ns_list) 
                    print(YELLOW + f"Server: {answered_by}" +RESET+ f" provided the following Ips for NS \"{query}\": \n{intermed_ips}\n") 
                    self.cache._add_entry(query, intermed_ips)
                    if resolve_level < 2: resolve_level+=1 
                    continue 

                #If no intermed exist #Out of Baliwick. 
                print(RED + f"Authoratative NS's from \"{answered_by}\" Contained no Additional-type-A-RR's to resolve NS's." + RESET) 
                print(f"Unresolved NS's: \n{ns_names}") 
                print(RED + f"Now attempting to resolve: {ns_names[-1]} using ROOT_SERVERS list\n" + RESET)
               
                OOB_stack.append((current_target, ns_names)) 
                current_target = OOB_stack[-1][1].pop() #current_target = name of the NS just added to stack 
                current_ns_list = None 
               
                resolve_level = 0 
                continue 

            #Else no data/domain/unexpected 
            if any(rr.rtype == QTYPE.SOA for rr in resp_authority): 
                raise ValueError(f"[error] NODATA in {current_target}") 
            if resp["header"].rcode == RCODE.NXDOMAIN: 
                raise ValueError(f"[error] NXDOMAIN {self.qname}") 
            raise ValueError("[error] unexpected response shape")
@staticmethod
def validate_domain(name):
    if not name:
        return False, "Empty input."
    if len(name) > 253:
        return False, "Domain too long (max 253 characters)."

    labels = name.split(".")
    if len(labels) < 2:
        return False, "Domain should contain at least one dot (e.g., example.com)."
    for label in labels:
        if not (1 <= len(label) <= 63):
            return False, f"Label '{label}' length must be 1–63."
        if label.isalnum() == False:
            return False, f"Label '{label} must be alphanum'"
    return True, None

def main():
    sock = socket(AF_INET, SOCK_DGRAM) #AF_NET = (host ipv4, port), DGRAM =socket type (hardware os stuff)
    sock.settimeout(2) #2s to timout from start of any socket opperands 
    cache = DNSCache() #custom DNS Record cache 
    
    while True:
        command = input("Enter a domain name, or command. For Usage enter: -h or --help\n>")
        #Input options 
        if command == '.exit':
            break
        elif command == "-h" or command == "--help":
            print(
                "-h --help - gives options of inputs\n",
                ".list - lists the DNS RR's cached and their index N\n",
                ".exit - quits loop and progran\n"
                ".clear - clears the local DNS cache\n",
                ".remove N - removes element at index \'N\' from Cache\n" 
            )
        elif command == '.list':
            cache.list_cache()
            continue
        elif command == '.clear':
            cache.clear()
            continue
        elif command.startswith('.remove'):
            N = int(command.replace(".remove ", ""))
            if N is None:
                continue
            try:
                cache.remove(N)
            except ValueError as e:
                print(str(e))
            except IndexError:
                # In case your cache.remove raises IndexError instead
                print("Invalid index for '.remove'. Use '.list' to see valid indices.")
            continue
        valid, err = validate_domain (command)
        if not valid:
            print(f"Invalid domain: {err}")
            continue

        resolver = Resolver(sock, cache)
        try:
            resolver.resolve(command)
        except Exception as e:
            print(f"Resolution Error Occured: {e}")
    sock.close()

if __name__ == "__main__":
    main()
