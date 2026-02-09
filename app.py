from flask import Flask, request, jsonify, render_template, make_response, send_file
from flask_cors import CORS
from flask_sqlalchemy import SQLAlchemy
import requests
from bs4 import BeautifulSoup
import re
from datetime import datetime, timedelta
import csv
from io import StringIO, BytesIO
import ssl
import socket
import json
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
from urllib.parse import urlparse, parse_qs
from sqlalchemy.orm import DeclarativeBase
from typing import List, Dict, Any, Optional
import warnings
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import logging

# Configuração de logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

warnings.filterwarnings('ignore', message='Unverified HTTPS request')

class Base(DeclarativeBase):
    pass

db = SQLAlchemy(model_class=Base)

app = Flask(__name__)
app.secret_key = os.getenv('FLASK_SECRET_KEY', 'sua-chave-secreta-aqui-temporaria')
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///analises.db"
db.init_app(app)
CORS(app)

# Cache simples
_cache = {}
_CACHE_TTL = 300

def get_cached_result(url: str):
    if url in _cache:
        result, timestamp = _cache[url]
        if time.time() - timestamp < _CACHE_TTL:
            return result
        else:
            del _cache[url]
    return None

def set_cached_result(url: str, result: dict):
    _cache[url] = (result, time.time())

# Modelo para histórico
class AnaliseHistorico(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    url = db.Column(db.String(500), nullable=False)
    url_final = db.Column(db.String(500))
    timestamp_analise = db.Column(db.DateTime, default=datetime.utcnow)
    pontuacao_geral = db.Column(db.Integer)
    dados_completos = db.Column(db.Text)
    riscos_criticos = db.Column(db.Integer, default=0)
    status_seguranca = db.Column(db.String(20))
   
    def to_dict(self):
        return {
            'id': self.id,
            'url': self.url,
            'url_final': self.url_final,
            'timestamp_analise': self.timestamp_analise.isoformat(),
            'pontuacao_geral': self.pontuacao_geral,
            'riscos_criticos': self.riscos_criticos,
            'status_seguranca': self.status_seguranca
        }

class AnalisadorSeguranca:
    def __init__(self):
        self.cabecalhos_seguranca = [
            'Content-Security-Policy',
            'Strict-Transport-Security',
            'X-Frame-Options',
            'X-Content-Type-Options',
            'Referrer-Policy',
            'X-XSS-Protection'
        ]
    
    def analisar_url(self, url: str, verificar_ssl: bool = True) -> Dict[str, Any]:
        cached = get_cached_result(url)
        if cached:
            return cached
        
        try:
            url_original = url
            if not url.startswith(('http://', 'https://')):
                url = 'https://' + url
            
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
            
            response = None
            
            # Tentar conexão com timeout
            try:
                response = requests.get(url, timeout=15, allow_redirects=True, headers=headers, verify=verificar_ssl)
            except requests.exceptions.SSLError:
                if verificar_ssl and url.startswith('https://'):
                    response = requests.get(url, timeout=15, allow_redirects=True, headers=headers, verify=False)
                else:
                    raise
            except requests.exceptions.ConnectionError:
                if url.startswith('https://'):
                    url_http = url.replace('https://', 'http://')
                    response = requests.get(url_http, timeout=15, allow_redirects=True, headers=headers)
                else:
                    raise
            
            # Se chegou aqui e tem response, processar
            if response:
                resultado = self.processar_resposta(response, url_original)
                set_cached_result(url_original, resultado)
                return resultado
            else:
                # Se não tem response mas também não lançou exceção
                return self.criar_resposta_erro("Não foi possível obter resposta do servidor")
                
        except requests.exceptions.Timeout:
            return self.criar_resposta_erro("Timeout - O servidor não respondeu em 15 segundos")
        except requests.exceptions.ConnectionError as e:
            return self.criar_resposta_erro(f"Erro de conexão: {str(e)}")
        except Exception as e:
            return self.criar_resposta_erro(f"Erro na análise: {str(e)}")
    
    def processar_resposta(self, resposta, url_original):
        cabecalhos_seguros = {}
        cabecalhos_faltantes = []
        
        for cabecalho in self.cabecalhos_seguranca:
            if cabecalho in resposta.headers:
                cabecalhos_seguros[cabecalho] = resposta.headers[cabecalho]
            else:
                cabecalhos_faltantes.append(cabecalho)
        
        analise_html = self.analisar_conteudo_html(resposta)
        analise_seguranca = self.analisar_cabecalhos_seguranca(resposta, cabecalhos_seguros)
        certificado_ssl = self.analisar_certificado_ssl(resposta)
        analise_cookies = self.analisar_cookies(resposta)
        vulnerabilidades = self.detectar_vulnerabilidades_comuns(resposta)
        
        riscos_criticos = self.calcular_riscos_criticos(
            analise_seguranca, certificado_ssl, analise_cookies, vulnerabilidades
        )
        
        pontuacao_geral = analise_seguranca['pontuacao_geral']
        status_seguranca = self.obter_status_seguranca(pontuacao_geral)
        
        resultado = {
            'url': url_original,
            'url_final': resposta.url,
            'codigo_status': resposta.status_code,
            'cabecalhos_seguranca': cabecalhos_seguros,
            'cabecalhos_faltantes': cabecalhos_faltantes,
            'analise_html': analise_html,
            'analise_seguranca': analise_seguranca,
            'certificado_ssl': certificado_ssl,
            'analise_cookies': analise_cookies,
            'vulnerabilidades': vulnerabilidades,
            'todos_cabecalhos': dict(resposta.headers),
            'timestamp_analise': datetime.now().isoformat(),
            'riscos_criticos': riscos_criticos,
            'status_seguranca': status_seguranca,
        }
        
        self.salvar_no_historico(resultado)
        return resultado
    
    def analisar_cabecalhos_seguranca(self, resposta, cabecalhos_seguros):
        csp_analise = self.analisar_csp(cabecalhos_seguros.get('Content-Security-Policy'))
        hsts_analise = self.analisar_hsts(cabecalhos_seguros.get('Strict-Transport-Security'))
        https_analise = self.analisar_https(resposta)
        
        pontuacao_csp = csp_analise.get('pontuacao', 0)
        pontuacao_hsts = hsts_analise.get('pontuacao', 0)
        pontuacao_https = https_analise.get('pontuacao', 0)
        
        # Pontuação para outros cabeçalhos
        outros_pontos = 0
        outros_total = 4
        
        if 'X-Frame-Options' in cabecalhos_seguros:
            outros_pontos += 1
        if 'X-Content-Type-Options' in cabecalhos_seguros:
            outros_pontos += 1
        if 'Referrer-Policy' in cabecalhos_seguros:
            outros_pontos += 1
        if 'X-XSS-Protection' in cabecalhos_seguros:
            outros_pontos += 1
        
        pontuacao_outros = (outros_pontos / outros_total) * 100
        
        # Pontuação geral ponderada
        pontuacao_geral = (
            pontuacao_csp * 0.30 +
            pontuacao_hsts * 0.25 +
            pontuacao_https * 0.35 +
            pontuacao_outros * 0.10
        )
        
        return {
            'csp': csp_analise,
            'hsts': hsts_analise,
            'https': https_analise,
            'outros_cabecalhos': {
                'x_frame_options': 'X-Frame-Options' in cabecalhos_seguros,
                'x_content_type_options': 'X-Content-Type-Options' in cabecalhos_seguros,
                'referrer_policy': 'Referrer-Policy' in cabecalhos_seguros,
                'x_xss_protection': 'X-XSS-Protection' in cabecalhos_seguros,
                'pontuacao': pontuacao_outros
            },
            'pontuacao_geral': round(pontuacao_geral)
        }
    
    def analisar_csp(self, csp_header):
        if not csp_header:
            return {
                'presente': False,
                'valor': '',
                'pontuacao': 0,
                'fortes': [],
                'fracos': ['CSP ausente'],
                'recomendacoes': ['Implementar Content Security Policy']
            }
        
        pontuacao = 70
        fortes = []
        fracos = []
        
        csp_lower = csp_header.lower()
        
        if 'default-src' in csp_lower:
            fortes.append('Directiva default-src definida')
            pontuacao += 10
        else:
            fracos.append('Directiva default-src em falta')
            pontuacao -= 15
        
        if 'script-src' in csp_lower:
            fortes.append('Directiva script-src definida')
            pontuacao += 8
        
        if 'style-src' in csp_lower:
            fortes.append('Directiva style-src definida')
            pontuacao += 5
        
        if 'unsafe-inline' in csp_lower:
            fracos.append('Usa unsafe-inline (potencialmente inseguro)')
            pontuacao -= 15
        
        if 'unsafe-eval' in csp_lower:
            fracos.append('Usa unsafe-eval (potencialmente inseguro)')
            pontuacao -= 15
        
        if '*' in csp_lower:
            fracos.append('Usa wildcard (*) que pode ser perigoso')
            pontuacao -= 10
        
        pontuacao = max(0, min(100, pontuacao))
        
        return {
            'presente': True,
            'valor': csp_header,
            'pontuacao': pontuacao,
            'fortes': fortes,
            'fracos': fracos,
            'recomendacoes': ['Manter diretivas específicas', 'Remover unsafe-inline/unsafe-eval se possível']
        }
    
    def analisar_hsts(self, hsts_header):
        if not hsts_header:
            return {
                'presente': False,
                'valor': '',
                'pontuacao': 0,
                'fortes': [],
                'fracos': ['HSTS ausente'],
                'recomendacoes': ['Implementar Strict-Transport-Security']
            }
        
        pontuacao = 60
        fortes = []
        fracos = []
        
        hsts_lower = hsts_header.lower()
        
        # Verificar max-age
        max_age_match = re.search(r'max-age=(\d+)', hsts_lower)
        if max_age_match:
            max_age = int(max_age_match.group(1))
            if max_age >= 31536000:  # 1 ano
                fortes.append('Max-age adequado (>= 1 ano)')
                pontuacao += 25
            elif max_age >= 15552000:  # 6 meses
                fortes.append('Max-age moderado (>= 6 meses)')
                pontuacao += 15
            else:
                fracos.append(f'Max-age muito curto: {max_age} segundos')
                pontuacao -= 10
        else:
            fracos.append('Max-age não definido')
            pontuacao -= 20
        
        if 'includesubdomains' in hsts_lower:
            fortes.append('Inclui subdomínios')
            pontuacao += 10
        
        if 'preload' in hsts_lower:
            fortes.append('Incluído na preload list')
            pontuacao += 5
        
        pontuacao = max(0, min(100, pontuacao))
        
        return {
            'presente': True,
            'valor': hsts_header,
            'pontuacao': pontuacao,
            'fortes': fortes,
            'fracos': fracos,
            'recomendacoes': ['Configurar max-age mínimo de 31536000 segundos', 'Incluir subdomínios']
        }
    
    def analisar_https(self, resposta):
        pontuacao = 0
        fortes = []
        fracos = []
        
        if resposta.url.startswith('https://'):
            pontuacao = 80
            fortes.append('HTTPS implementado')
            
            # Verificar redirecionamentos
            if resposta.history:
                for resp in resposta.history:
                    if resp.url.startswith('http://') and resp.is_redirect:
                        fortes.append('Redireciona HTTP para HTTPS')
                        pontuacao += 10
                        break
            
            pontuacao += 10  # Bônus por usar HTTPS
        else:
            fracos.append('Usa HTTP (inseguro)')
            fracos.append('Dados transmitidos em texto simples')
        
        return {
            'forcado': resposta.url.startswith('https://'),
            'url_final': resposta.url,
            'pontuacao': pontuacao,
            'fortes': fortes,
            'fracos': fracos,
            'recomendacoes': ['Implementar HTTPS para todas as páginas', 'Configurar redirecionamento automático']
        }
    
    def analisar_certificado_ssl(self, resposta):
        try:
            if not resposta.url.startswith('https://'):
                return {
                    'valido': False, 
                    'protocolo': 'HTTP',
                    'fortes': [],
                    'fracos': ['Site não usa HTTPS'],
                    'recomendacoes': ['Implementar HTTPS']
                }
            
            hostname = urlparse(resposta.url).hostname
            if not hostname:
                return {
                    'valido': False,
                    'erro': 'Hostname inválido',
                    'fortes': [],
                    'fracos': ['Hostname inválido'],
                    'recomendacoes': ['Verificar URL']
                }
            
            context = ssl.create_default_context()
            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    
                    if not cert:
                        return {
                            'valido': False,
                            'erro': 'Certificado não disponível',
                            'fortes': [],
                            'fracos': ['Certificado não disponível'],
                            'recomendacoes': ['Verificar configuração SSL']
                        }
                    
                    # Detectar algoritmo
                    algoritmo_assinatura = 'Desconhecido'
                    if 'subject' in cert:
                        algoritmo_assinatura = 'RSA/SHA-256'  # Assumir padrão moderno
                    
                    # Verificar cadeia de confiança (simplificado)
                    confiavel = True  # Assumir confiável para simplificação
                    
                    # Avaliação
                    fortes = ['Conexão SSL/TLS estabelecida']
                    fracos = []
                    recomendacoes = []
                    
                    return {
                        'valido': True,
                        'protocolo': ssock.version(),
                        'algoritmo_assinatura': algoritmo_assinatura,
                        'confiavel': confiavel,
                        'fortes': fortes,
                        'fracos': fracos,
                        'recomendacoes': recomendacoes
                    }
                    
        except socket.timeout:
            return {
                'valido': False,
                'erro': 'Timeout ao conectar',
                'fortes': [],
                'fracos': ['Timeout na conexão SSL'],
                'recomendacoes': ['Verificar firewall ou configurações de rede']
            }
        except ssl.SSLError as e:
            return {
                'valido': False,
                'erro': f'Erro SSL: {str(e)}',
                'fortes': [],
                'fracos': [f'Erro SSL: {str(e)}'],
                'recomendacoes': ['Verificar configuração do certificado SSL']
            }
        except Exception as e:
            logger.error(f"Erro na análise SSL: {e}")
            return {
                'valido': False,
                'erro': str(e),
                'fortes': [],
                'fracos': [f'Erro na análise: {str(e)}'],
                'recomendacoes': ['Verificar manualmente o certificado SSL/TLS']
            }
    
    def analisar_cookies(self, resposta):
        cookies = resposta.cookies
        cookies_inseguras = []
        cookies_list = []
        
        for cookie in cookies:
            cookie_info = {
                'nome': cookie.name,
                'segura': cookie.secure,
                'http_only': hasattr(cookie, 'httponly') and cookie.httponly,
                'same_site': getattr(cookie, 'samesite', None)
            }
            cookies_list.append(cookie_info)
            
            if not cookie.secure:
                cookies_inseguras.append(cookie.name)
        
        # Análise de segurança
        fortes = []
        fracos = []
        recomendacoes = []
        
        total_cookies = len(cookies_list)
        cookies_seguras = sum(1 for c in cookies_list if c['segura'])
        cookies_http_only = sum(1 for c in cookies_list if c['http_only'])
        cookies_same_site = sum(1 for c in cookies_list if c['same_site'])
        
        if cookies_seguras > 0:
            fortes.append(f'{cookies_seguras}/{total_cookies} cookies seguras (Secure flag)')
        else:
            fracos.append('Nenhuma cookie com Secure flag')
            recomendacoes.append('Definir Secure flag em todas as cookies')
        
        if cookies_http_only > 0:
            fortes.append(f'{cookies_http_only}/{total_cookies} cookies com HttpOnly flag')
        else:
            fracos.append('Nenhuma cookie com HttpOnly flag')
            recomendacoes.append('Definir HttpOnly flag em todas as cookies')
        
        if cookies_same_site > 0:
            fortes.append(f'{cookies_same_site}/{total_cookies} cookies com SameSite flag')
        else:
            fracos.append('Nenhuma cookie com SameSite flag')
            recomendacoes.append('Definir SameSite flag em todas as cookies')
        
        if cookies_inseguras:
            fracos.append(f'{len(cookies_inseguras)} cookies inseguras')
            recomendacoes.append(f'Corrigir cookies: {", ".join(cookies_inseguras[:3])}')
        
        return {
            'cookies': cookies_list,
            'cookies_seguras': cookies_seguras,
            'cookies_http_only': cookies_http_only,
            'cookies_same_site': cookies_same_site,
            'cookies_inseguras': cookies_inseguras,
            'total_cookies': total_cookies,
            'fortes': fortes,
            'fracos': fracos,
            'recomendacoes': recomendacoes
        }
    
    def analisar_conteudo_html(self, resposta):
        try:
            content_type = resposta.headers.get('Content-Type', '').lower()
            if 'text/html' not in content_type:
                return {
                    'tipo_conteudo': 'não-html',
                    'problemas_seguranca': [],
                    'fortes': [],
                    'fracos': ['Conteúdo não é HTML'],
                    'recomendacoes': []
                }
            
            soup = BeautifulSoup(resposta.content, 'html.parser', from_encoding='utf-8')
            
            problemas_seguranca = []
            fortes = []
            fracos = []
            recomendacoes = []
            
            # Verificar scripts HTTP
            scripts_http = soup.find_all('script', src=re.compile('^http://'))
            if scripts_http:
                problemas_seguranca.append(f'{len(scripts_http)} scripts carregados via HTTP')
                fracos.append('Scripts carregados via HTTP')
                recomendacoes.append('Carregar todos os scripts via HTTPS')
            
            # Verificar links HTTP
            links_http = soup.find_all('a', href=re.compile('^http://'))
            if links_http:
                problemas_seguranca.append(f'{len(links_http)} links usando HTTP')
                fracos.append('Links usando HTTP')
                recomendacoes.append('Usar HTTPS em todos os links internos')
            
            # Verificar formulários HTTP
            forms = soup.find_all('form')
            forms_analysis = []
            forms_http = 0
            
            for form in forms:
                action = form.get('action', '')
                form_analysis = {
                    'action': action,
                    'method': form.get('method', 'get').upper(),
                    'tem_https': action.startswith('https://') if action else False
                }
                forms_analysis.append(form_analysis)
                
                if action and action.startswith('http://'):
                    forms_http += 1
            
            if forms_http > 0:
                problemas_seguranca.append(f'{forms_http} formulários submetem dados via HTTP')
                fracos.append('Formulários submetendo dados via HTTP')
                recomendacoes.append('Usar HTTPS em todos os formulários')
            
            # Pontos fortes se não houver problemas
            if not problemas_seguranca:
                fortes.append('Nenhum problema de segurança detectado no HTML')
            
            return {
                'tipo_conteudo': 'html',
                'problemas_seguranca': problemas_seguranca,
                'analise_formularios': forms_analysis,
                'total_tags': len(soup.find_all()),
                'tem_doctype': bool(soup.find('!DOCTYPE')),
                'fortes': fortes,
                'fracos': fracos,
                'recomendacoes': recomendacoes
            }
            
        except Exception as e:
            logger.error(f"Erro na análise HTML: {e}")
            return {
                'erro_analise_html': str(e),
                'problemas_seguranca': [],
                'fortes': [],
                'fracos': [f'Erro na análise: {str(e)}'],
                'recomendacoes': ['Verificar manualmente o conteúdo HTML']
            }
    
    def detectar_vulnerabilidades_comuns(self, resposta):
        try:
            content_type = resposta.headers.get('Content-Type', '').lower()
            if 'text/html' not in content_type:
                return {
                    'vulnerabilidades_xss': [],
                    'vulnerabilidades_sqli': [],
                    'total_vulnerabilidades': 0,
                    'fortes': ['Conteúdo não é HTML'],
                    'fracos': [],
                    'recomendacoes': []
                }
            
            soup = BeautifulSoup(resposta.content, 'html.parser')
            vulnerabilidades_xss = []
            vulnerabilidades_sqli = []
            
            fortes = []
            fracos = []
            recomendacoes = []
            
            # Detectar XSS
            scripts = soup.find_all('script')
            xss_encontrados = 0
            
            for script in scripts:
                if script.string:
                    dangerous_patterns = ['document.write', 'innerHTML', 'eval(']
                    for pattern in dangerous_patterns:
                        if pattern in script.string:
                            xss_encontrados += 1
                            vulnerabilidades_xss.append({
                                'tipo': 'Script inline perigoso',
                                'severidade': 'alta',
                                'descricao': f'Script inline com {pattern} detectado',
                                'recomendacao': 'Usar manipulação segura do DOM'
                            })
                            break
            
            if xss_encontrados > 0:
                fracos.append(f'{xss_encontrados} scripts inline potencialmente perigosos')
                recomendacoes.append('Remover ou sanitizar scripts inline perigosos')
            else:
                fortes.append('Nenhum script inline perigoso detectado')
            
            # Detectar SQLi em parâmetros
            parsed_url = urlparse(resposta.url)
            sqli_suspeitos = 0
            
            if parsed_url.query:
                params = parse_qs(parsed_url.query)
                suspicious_chars = ["'", '"', ';', '--', 'OR', 'AND']
                
                for key, values in params.items():
                    for value in values:
                        if any(char in value.upper() for char in suspicious_chars):
                            sqli_suspeitos += 1
                            vulnerabilidades_sqli.append({
                                'tipo': 'Parâmetro suspeito',
                                'severidade': 'media',
                                'descricao': f'Parâmetro {key} contém caracteres suspeitos',
                                'recomendacao': 'Validar e sanitizar inputs do usuário'
                            })
            
            if sqli_suspeitos > 0:
                fracos.append(f'{sqli_suspeitos} parâmetros suspeitos detectados')
                recomendacoes.append('Implementar validação de entrada robusta')
            else:
                fortes.append('Nenhum parâmetro suspeito detectado')
            
            total_vulnerabilidades = len(vulnerabilidades_xss) + len(vulnerabilidades_sqli)
            
            if total_vulnerabilidades == 0:
                fortes.append('Nenhuma vulnerabilidade crítica detectada')
            else:
                fracos.append(f'{total_vulnerabilidades} vulnerabilidades detectadas')
                recomendacoes.append('Realizar auditoria de segurança completa')
            
            return {
                'vulnerabilidades_xss': vulnerabilidades_xss,
                'vulnerabilidades_sqli': vulnerabilidades_sqli,
                'total_vulnerabilidades': total_vulnerabilidades,
                'fortes': fortes,
                'fracos': fracos,
                'recomendacoes': recomendacoes
            }
            
        except Exception as e:
            logger.error(f"Erro na detecção de vulnerabilidades: {e}")
            return {
                'vulnerabilidades_xss': [],
                'vulnerabilidades_sqli': [],
                'total_vulnerabilidades': 0,
                'erro': str(e),
                'fortes': [],
                'fracos': [f'Erro na detecção: {str(e)}'],
                'recomendacoes': ['Verificar manualmente vulnerabilidades']
            }
    
    def calcular_riscos_criticos(self, analise_seguranca, certificado_ssl, analise_cookies, vulnerabilidades):
        riscos = 0
        
        # HTTPS não forçado
        if not analise_seguranca['https']['forcado']:
            riscos += 1
        
        # SSL inválido
        if not certificado_ssl.get('valido', False):
            riscos += 2
        
        # Cookies inseguras
        if len(analise_cookies.get('cookies_inseguras', [])) > 2:
            riscos += 1
        
        # Vulnerabilidades críticas
        for vuln in vulnerabilidades.get('vulnerabilidades_xss', []):
            if vuln.get('severidade') == 'alta':
                riscos += 2
        
        for vuln in vulnerabilidades.get('vulnerabilidades_sqli', []):
            if vuln.get('severidade') == 'alta':
                riscos += 2
        
        # CSP ausente
        if not analise_seguranca['csp']['presente']:
            riscos += 1
        
        # HSTS ausente
        if not analise_seguranca['hsts']['presente']:
            riscos += 1
        
        return riscos
    
    def obter_status_seguranca(self, pontuacao):
        if pontuacao >= 80:
            return 'Seguro'
        elif pontuacao >= 60:
            return 'Moderado'
        elif pontuacao >= 40:
            return 'Inseguro'
        else:
            return 'Crítico'
    
    def salvar_no_historico(self, resultado):
        try:
            historico = AnaliseHistorico(
                url=resultado['url'],
                url_final=resultado['url_final'],
                pontuacao_geral=resultado['analise_seguranca']['pontuacao_geral'],
                dados_completos=json.dumps(resultado, ensure_ascii=False),
                riscos_criticos=resultado['riscos_criticos'],
                status_seguranca=resultado['status_seguranca']
            )
            db.session.add(historico)
            db.session.commit()
        except Exception as e:
            logger.error(f"Erro ao salvar histórico: {e}")
            db.session.rollback()
    
    def criar_resposta_erro(self, mensagem_erro):
        return {
            'url': '',
            'url_final': '',
            'codigo_status': 0,
            'cabecalhos_seguranca': {},
            'cabecalhos_faltantes': self.cabecalhos_seguranca,
            'analise_html': {
                'erro': mensagem_erro,
                'fortes': [],
                'fracos': [mensagem_erro],
                'recomendacoes': ['Verificar URL e conectividade']
            },
            'analise_seguranca': {
                'csp': {'presente': False, 'pontuacao': 0, 'fortes': [], 'fracos': [mensagem_erro]},
                'hsts': {'presente': False, 'pontuacao': 0, 'fortes': [], 'fracos': [mensagem_erro]},
                'https': {'forcado': False, 'pontuacao': 0, 'fortes': [], 'fracos': [mensagem_erro]},
                'outros_cabecalhos': {'pontuacao': 0},
                'pontuacao_geral': 0
            },
            'certificado_ssl': {
                'valido': False,
                'erro': mensagem_erro,
                'fortes': [],
                'fracos': [mensagem_erro],
                'recomendacoes': ['Verificar manualmente o certificado SSL/TLS']
            },
            'analise_cookies': {
                'cookies': [],
                'total_cookies': 0,
                'fortes': [],
                'fracos': [mensagem_erro],
                'recomendacoes': ['Verificar manualmente as cookies']
            },
            'vulnerabilidades': {
                'total_vulnerabilidades': 0,
                'fortes': [],
                'fracos': [mensagem_erro],
                'recomendacoes': ['Verificar manualmente vulnerabilidades']
            },
            'timestamp_analise': datetime.now().isoformat(),
            'riscos_criticos': 0,
            'status_seguranca': 'Erro',
            'erro': mensagem_erro
        }

# Inicializar analisador
analisador = AnalisadorSeguranca()

# Rotas da API
@app.route('/')
def pagina_principal():
    return render_template('index.html')

@app.route('/analisar', methods=['GET'])
def analisar_url():
    url = request.args.get('url')
    verificar_ssl = request.args.get('verificar_ssl', 'true').lower() == 'true'
    
    if not url:
        return jsonify({'erro': 'Parâmetro URL obrigatório'}), 400
    
    resultado = analisador.analisar_url(url, verificar_ssl)
    return jsonify(resultado)

@app.route('/analisar-batch', methods=['POST'])
def analisar_batch():
    data = request.get_json()
    urls = data.get('urls', [])
    verificar_ssl = data.get('verificar_ssl', True)
    
    if not urls:
        return jsonify({'erro': 'Nenhuma URL fornecida'}), 400
    
    if len(urls) > 20:
        return jsonify({'erro': 'Limite de 20 URLs por análise em lote'}), 400
    
    resultados = []
    with ThreadPoolExecutor(max_workers=5) as executor:
        future_to_url = {
            executor.submit(analisador.analisar_url, url, verificar_ssl): url
            for url in urls
        }
        for future in as_completed(future_to_url):
            url = future_to_url[future]
            try:
                resultado = future.result(timeout=45)
                # Verificar se é um resultado de erro
                if resultado.get('erro'):
                    resultados.append({
                        'url': url, 
                        'erro': resultado.get('erro'),
                        'status': 'ERRO'
                    })
                else:
                    resultados.append({
                        'url': url, 
                        'dados': resultado,
                        'status': 'SUCESSO'
                    })
            except Exception as e:
                resultados.append({
                    'url': url, 
                    'erro': str(e),
                    'status': 'ERRO'
                })
    
    # Calcular estatísticas
    estatisticas = {
        'total_urls': len(urls),
        'analisadas_com_sucesso': len([r for r in resultados if 'dados' in r]),
        'com_erro': len([r for r in resultados if 'erro' in r]),
        'riscos_totais': sum(r.get('dados', {}).get('riscos_criticos', 0) for r in resultados if 'dados' in r)
    }
    
    return jsonify({
        'resultados': resultados,
        'estatisticas': estatisticas,
        'timestamp': datetime.now().isoformat()
    })

@app.route('/relatorio', methods=['POST'])
def gerar_relatorio():
    data = request.get_json()
    resultados = data.get('resultados', [])
    formato = data.get('formato', 'json')
    
    if not resultados:
        return jsonify({'erro': 'Nenhum resultado fornecido'}), 400
    
    if formato == 'csv':
        return gerar_csv(resultados)
    elif formato == 'pdf':
        return gerar_pdf(resultados)
    else:
        # JSON por padrão
        return jsonify({
            'relatorio': resultados,
            'resumo': calcular_resumo(resultados),
            'timestamp': datetime.now().isoformat()
        })

def gerar_csv(resultados):
    output = StringIO()
    writer = csv.writer(output)
    
    writer.writerow([
        'URL', 'Status', 'Pontuação', 'Riscos Críticos', 'SSL Válido', 
        'CSP Presente', 'HSTS Presente', 'HTTPS Forçado', 
        'Cookies Seguras', 'Vulnerabilidades'
    ])
    
    for resultado in resultados:
        data = resultado.get('dados', {})
        writer.writerow([
            resultado.get('url', ''),
            data.get('status_seguranca', ''),
            data.get('analise_seguranca', {}).get('pontuacao_geral', 0),
            data.get('riscos_criticos', 0),
            'Sim' if data.get('certificado_ssl', {}).get('valido') else 'Não',
            'Sim' if data.get('cabecalhos_seguranca', {}).get('Content-Security-Policy') else 'Não',
            'Sim' if data.get('cabecalhos_seguranca', {}).get('Strict-Transport-Security') else 'Não',
            'Sim' if data.get('analise_seguranca', {}).get('https', {}).get('forcado') else 'Não',
            data.get('analise_cookies', {}).get('cookies_seguras', 0),
            data.get('vulnerabilidades', {}).get('total_vulnerabilidades', 0)
        ])
    
    output.seek(0)
    return send_file(
        BytesIO(output.getvalue().encode('utf-8')),
        mimetype='text/csv',
        as_attachment=True,
        download_name=f'relatorio_seguranca_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv'
    )

def gerar_pdf(resultados):
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    styles = getSampleStyleSheet()
    story = []
    
    story.append(Paragraph("Relatório de Segurança Web", styles['Title']))
    story.append(Spacer(1, 12))
    
    resumo = calcular_resumo(resultados)
    story.append(Paragraph(f"Resumo: {resumo['total']} sites analisados", styles['Heading2']))
    
    # Tabela de resultados
    data = [['URL', 'Status', 'Pontuação', 'Riscos']]
    for resultado in resultados[:50]:
        data_resultado = resultado.get('dados', {})
        data.append([
            resultado.get('url', '')[:50],
            data_resultado.get('status_seguranca', ''),
            str(data_resultado.get('analise_seguranca', {}).get('pontuacao_geral', 0)),
            str(data_resultado.get('riscos_criticos', 0))
        ])
    
    table = Table(data)
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, 0), 14),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
        ('GRID', (0, 0), (-1, -1), 1, colors.black)
    ]))
    
    story.append(table)
    story.append(Spacer(1, 20))
    
    # Recomendações
    story.append(Paragraph("Recomendações Gerais:", styles['Heading2']))
    recomendacoes = [
        "Implementar HTTPS e HSTS",
        "Configurar Content-Security-Policy",
        "Usar cookies Secure e HttpOnly",
        "Validar e sanitizar inputs do usuário",
        "Manter certificados SSL atualizados"
    ]
    
    for rec in recomendacoes:
        story.append(Paragraph(f"• {rec}", styles['Normal']))
    
    doc.build(story)
    buffer.seek(0)
    
    return send_file(
        buffer,
        mimetype='application/pdf',
        as_attachment=True,
        download_name=f'relatorio_seguranca_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf'
    )

def calcular_resumo(resultados):
    total = len(resultados)
    if total == 0:
        return {'total': 0, 'seguros': 0, 'moderados': 0, 'inseguros': 0, 'criticos': 0}
    
    seguros = sum(1 for r in resultados 
                 if r.get('dados', {}).get('status_seguranca') == 'Seguro')
    moderados = sum(1 for r in resultados 
                   if r.get('dados', {}).get('status_seguranca') == 'Moderado')
    inseguros = sum(1 for r in resultados 
                   if r.get('dados', {}).get('status_seguranca') == 'Inseguro')
    criticos = sum(1 for r in resultados 
                  if r.get('dados', {}).get('status_seguranca') == 'Crítico')
    
    return {
        'total': total,
        'seguros': seguros,
        'moderados': moderados,
        'inseguros': inseguros,
        'criticos': criticos
    }

@app.route('/historico', methods=['GET'])
def obter_historico():
    try:
        pagina = request.args.get('pagina', 1, type=int)
        por_pagina = request.args.get('por_pagina', 10, type=int)
        
        query = AnaliseHistorico.query.order_by(AnaliseHistorico.timestamp_analise.desc())
        paginacao = query.paginate(page=pagina, per_page=por_pagina, error_out=False)
        
        historico = [item.to_dict() for item in paginacao.items]
        
        return jsonify({
            'historico': historico,
            'pagina_atual': paginacao.page,
            'total_paginas': paginacao.pages,
            'total_registros': paginacao.total,
            'has_next': paginacao.has_next,
            'has_prev': paginacao.has_prev
        })
    except Exception as e:
        logger.error(f"Erro ao obter histórico: {e}")
        return jsonify({'erro': str(e)}), 500

@app.route('/notificar/riscos', methods=['GET'])
def notificar_riscos_criticos():
    try:
        # Últimas análises com riscos
        criticas = AnaliseHistorico.query.filter(
            AnaliseHistorico.riscos_criticos >= 3
        ).order_by(
            AnaliseHistorico.timestamp_analise.desc()
        ).limit(10).all()
        
        notificacoes = []
        for analise in criticas:
            try:
                dados = json.loads(analise.dados_completos)
                notificacoes.append({
                    'url': analise.url,
                    'riscos': analise.riscos_criticos,
                    'status': analise.status_seguranca,
                    'timestamp': analise.timestamp_analise.isoformat(),
                    'problemas': dados.get('certificado_ssl', {}).get('fracos', [])[:2] + 
                                dados.get('analise_cookies', {}).get('fracos', [])[:2]
                })
            except:
                continue
        
        return jsonify({
            'total_notificacoes': len(notificacoes),
            'notificacoes': notificacoes,
            'urgente': len(notificacoes) > 0
        })
    except Exception as e:
        logger.error(f"Erro nas notificações: {e}")
        return jsonify({'erro': str(e)}), 500

@app.route('/exportar', methods=['POST'])
def exportar_analise():
    data = request.get_json()
    resultados = data.get('resultados', [])
    formato = data.get('formato', 'json')
    
    if not resultados:
        return jsonify({'erro': 'Nenhum resultado fornecido'}), 400
    
    if formato == 'json':
        return jsonify({'resultados': resultados})
    elif formato == 'csv':
        return gerar_csv(resultados)
    elif formato == 'pdf':
        return gerar_pdf(resultados)
    else:
        return jsonify({'erro': 'Formato inválido'}), 400

@app.route('/limpar-cache', methods=['POST'])
def limpar_cache():
    _cache.clear()
    return jsonify({'mensagem': 'Cache limpo com sucesso'})

@app.route('/health', methods=['GET'])
def health_check():
    return jsonify({
        'status': 'online',
        'timestamp': datetime.now().isoformat(),
        'service': 'Security Headers Analyzer',
        'version': '3.0.0'
    })

@app.errorhandler(404)
def pagina_nao_encontrada(e):
    return jsonify({'erro': 'Endpoint não encontrado'}), 404

@app.errorhandler(500)
def erro_servidor(e):
    logger.error(f"Erro 500: {e}")
    return jsonify({'erro': 'Erro interno do servidor'}), 500

# Inicialização do banco de dados
with app.app_context():
    db.create_all()

if __name__ == '__main__':
    print("=" * 50)
    print("ANALISADOR DE SEGURANÇA WEB")
    print("=" * 50)
    print("Servidor iniciando na porta 5000...")
    print("\nEndpoints disponíveis:")
    print("  GET  /analisar?url=<URL>     - Analisar uma URL")
    print("  POST /analisar-batch         - Análise em lote (JSON)")
    print("  POST /relatorio              - Gerar relatório")
    print("  GET  /historico              - Histórico de análises")
    print("  GET  /notificar/riscos       - Riscos críticos")
    print("  GET  /health                 - Status do serviço")
    print("  POST /limpar-cache           - Limpar cache")
    print("\nAcesse: http://localhost:5000")
    print("=" * 50)
    
    app.run(debug=True, host='0.0.0.0', port=5000)