# test_analyzer.py
import requests
import json

def test_single_url():
    """Testa análise de uma única URL"""
    print("=== Teste de Análise Individual ===")
    
    url = "https://google.com"
    response = requests.get(f"http://localhost:5000/analyze?url={url}")
    
    if response.status_code == 200:
        result = response.json()
        print(f"URL: {result['url']}")
        print(f"Status: {result['status']}")
        print(f"Cabeçalhos de segurança encontrados: {len(result['security_headers'])}")
        
        for header, value in result['security_headers'].items():
            print(f"  ✓ {header}: {value}")
        
        print(f"Cabeçalhos ausentes: {len(result['missing_headers'])}")
        for header in result['missing_headers']:
            print(f"  ✗ {header}")
            
        print("\nAnálise HTML:")
        if 'html_analysis' in result:
            html_analysis = result['html_analysis']
            if 'security_issues' in html_analysis and html_analysis['security_issues']:
                print("  Problemas de segurança:")
                for issue in html_analysis['security_issues']:
                    print(f"    ⚠ {issue}")
            
            if 'recommendations' in html_analysis and html_analysis['recommendations']:
                print("  Recomendações:")
                for rec in html_analysis['recommendations']:
                    print(f"    💡 {rec}")
    
    else:
        print(f"Erro: {response.status_code} - {response.text}")

def test_batch_analysis():
    """Testa análise em lote de múltiplas URLs"""
    print("\n=== Teste de Análise em Lote ===")
    
    urls = [
        "https://google.com",
        "https://github.com", 
        "https://httpbin.org"
    ]
    
    payload = {
        "urls": urls
    }
    
    response = requests.post("http://localhost:5000/analyze-batch", json=payload)
    
    if response.status_code == 200:
        result = response.json()
        print(f"Total de URLs analisadas: {result['total_analyzed']}")
        
        for analysis in result['results']:
            print(f"\n{analysis['url']}:")
            print(f"  Status: {analysis['status']}")
            print(f"  Cabeçalhos presentes: {len(analysis['security_headers'])}")
            print(f"  Cabeçalhos ausentes: {len(analysis['missing_headers'])}")

def test_health():
    """Testa o health check"""
    print("\n=== Health Check ===")
    response = requests.get("http://localhost:5000/health")
    
    if response.status_code == 200:
        result = response.json()
        print(f"Status: {result['status']}")
        print(f"Serviço: {result['service']}")
    else:
        print(f"Erro no health check: {response.status_code}")

if __name__ == "__main__":
    # Executar testes
    try:
        test_health()
        test_single_url()
        test_batch_analysis()
    except requests.exceptions.ConnectionError:
        print("Erro: Servidor não está rodando. Execute primeiro o servidor Flask.")