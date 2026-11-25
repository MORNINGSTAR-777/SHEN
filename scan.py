with open(r'Project_170_Updated_Architecture\frontend\react-dashboard\src\App.tsx', 'r', encoding='utf-8') as f:
    lines = f.readlines()

for i, line in enumerate(lines):
    if '<section' in line or 'ThreatIntelligenceView' in line or 'AttackGraphView' in line:
        print(f'{i+1}: {line.strip()}')
