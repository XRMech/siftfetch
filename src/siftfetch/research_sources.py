"""Local source discovery. A candidate is never proof of access or an instruction to fetch."""
import re
from urllib.parse import quote, urlsplit

from siftfetch import egress_policy
from siftfetch.cleaner import site_api_urls


def _links(host, path):
    if host in {"doi.org", "dx.doi.org"} and re.fullmatch(r"10\.[0-9]{4,9}/[a-zA-Z0-9._();:/-]{1,200}", path):
        doi = quote(path, safe="/")
        yield "Crossref metadata", f"https://api.crossref.org/works/{doi}"
        yield "OpenAlex work and open locations", f"https://api.openalex.org/works/https://doi.org/{doi}"
        yield "Semantic Scholar metadata", f"https://api.semanticscholar.org/graph/v1/paper/DOI:{doi}?fields=title,abstract,openAccessPdf"
    if host in {"arxiv.org", "www.arxiv.org"}:
        match = re.fullmatch(r"(?:abs|pdf|html)/([0-9]{4}\.[0-9]{4,5}(?:v[0-9]+)?)(?:\.pdf)?", path)
        if match:
            paper = match[1]
            yield "arXiv abstract", f"https://arxiv.org/abs/{paper}"
            yield "arXiv PDF", f"https://arxiv.org/pdf/{paper}"
            yield "arXiv HTML where available", f"https://arxiv.org/html/{paper}"
    if host == "pubmed.ncbi.nlm.nih.gov" and re.fullmatch("[0-9]{1,10}", path):
        yield "Europe PMC", f"https://europepmc.org/article/MED/{path}"
        yield "PubMed XML", f"https://eutils.ncbi.nlm.nih.gov/entrez/eutils/efetch.fcgi?db=pubmed&id={path}&retmode=xml"
    if host == "github.com" and re.fullmatch(r"[a-zA-Z0-9_-]+/[a-zA-Z0-9_.-]+", path):
        yield "Repository README", f"https://api.github.com/repos/{path}/readme"
    if host == "data.gov" or host == "catalog.data.gov":
        match = re.fullmatch(r"dataset/([a-z0-9-]+)", path)
        if match:
            yield "Data.gov dataset", f"https://catalog.data.gov/api/3/action/package_show?id={match[1]}"


def discover(url):
    decision = egress_policy.check_url(url)
    if decision.action != "allow":
        raise egress_policy.EgressDenied(decision)
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.username is not None or parsed.query or parsed.fragment
            or parsed.port not in (443, None) or ".." in parsed.path.split("/")):
        return "Use a public HTTPS source URL without credentials, queries or fragments."
    candidates = list(_links(parsed.hostname, parsed.path.strip("/")))
    # Recovery adapters may append the configured contact address. Discovery
    # must never put that address into agent context.
    for link in site_api_urls(url):
        public = re.split(r"[?&](?:email|mailto)=", link, maxsplit=1, flags=re.I)[0]
        candidates.append(("Official API", public))
    lines = [f"- {label} — {link}" for label, link in candidates
             if link != url and egress_policy.check_url(link).action == "allow"]
    if not lines:
        return "No supported public alternatives found for this URL."
    return "Candidate sources only. Availability and access requirements are unverified.\n" + "\n".join(lines)
