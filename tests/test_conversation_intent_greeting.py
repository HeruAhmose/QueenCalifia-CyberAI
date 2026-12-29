"""Offline test of exact production intent selector without importing live services."""
import ast,re,unittest
from pathlib import Path
def selector(path):
    tree=ast.parse(Path(path).read_text(encoding='utf-8'))
    names={'_detect_intent','_tokenize','_recent_turns_blob','_recent_vuln_education_context'}
    nodes=[n for n in tree.body if (isinstance(n,ast.FunctionDef) and n.name in names) or (isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='PERSONAS' for t in n.targets))]
    scope={'re':re}
    exec(compile(ast.Module(body=nodes,type_ignores=[]),'actual-intent-selector','exec'),scope)
    return scope['_detect_intent']
class GreetingIntentContract(unittest.TestCase):
    def test_greeting_is_not_embedded_in_ordinary_questions(self):
        for text in ('Which city contains the garden?','What is a thing?','Which team has the highest score?','Explain this relationship.','What is the history of the town?','Which author wrote the book?','Which source is correct?'):
            with self.subTest(text=text):
                self.assertNotEqual(self.intent(text,'research',[]),'greeting')
    def test_standalone_greeting_retained(self):
        for text in ('Hi','Hello QC','Hey!','Good morning','Good evening','  Hi there'):
            with self.subTest(text=text):
                self.assertEqual(self.intent(text,'research',[]),'greeting')
    def setUp(self):
        root=Path(__file__).resolve().parents[1]
        actual=root/'backend/modules/conversation/engine.py'
        if not actual.exists():actual=Path(__file__).with_name('engine.py')
        self.intent=selector(actual)
if __name__=='__main__':unittest.main(verbosity=2)
