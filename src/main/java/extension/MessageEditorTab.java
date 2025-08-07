package extension;

import burp.BurpExtender;
import burp.IBurpExtenderCallbacks;
import burp.IExtensionHelpers;
import burp.IMessageEditorController;
import burp.IMessageEditorTab;
import burp.ITextEditor;
import extension.gql.GqlEditor;
import extension.gql.GqlQueryInjectionPoint;
import extension.gql.GqlQueryParser;
import extension.gql.GqlRequest;
import extension.gql.GqlRequestParser;
import extension.gql.GqlVariableInjectionPoint;
import extension.gql.GqlVariableParser;
import extension.utils.ArrayUtils;
import extension.utils.Logger;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JTabbedPane;

/**
 * Enhanced GraphQL tab that now supports batched GraphQL requests (an array of request objects).
 *
 * For every element inside the batch we create its own sub-tab ("Req 1", "Req 2", …) containing the
 * familiar "Query", "Variables", and "Injection Points" inner tabs.  Users can edit the first two,
 * and we merge any changes back into the correct slot inside the JSON array when the modified
 * message is requested by Burp.
 */
public class MessageEditorTab implements IMessageEditorTab {

  private static final Logger logger = BurpExtender.getLogger();

  private final IBurpExtenderCallbacks callbacks;
  private final IExtensionHelpers helpers;
  private final boolean editable;

  private final JTabbedPane batchPanel; // outer panel: one tab per request inside the batch

  private BurpRequest burpRequest;
  private String originalBody;

  // Lists that line up with the order of requests in the batch
  private final List<ITextEditor> txtQueries = new ArrayList<>();
  private final List<ITextEditor> txtVariables = new ArrayList<>();
  private final List<ITextEditor> txtInjectionPoints = new ArrayList<>();
  private List<GqlRequest> gqlRequests = new ArrayList<>();

  public MessageEditorTab(IMessageEditorController controller, boolean editable, IBurpExtenderCallbacks callbacks) {
    this.editable = editable;
    this.callbacks = callbacks;
    this.helpers = callbacks.getHelpers();

    this.batchPanel = new JTabbedPane();
  }

  @Override
  public String getTabCaption() {
    return "GraphQL";
  }

  @Override
  public Component getUiComponent() {
    return batchPanel;
  }

  @Override
  public boolean isEnabled(byte[] content, boolean isRequest) {
    if (isRequest) {
      String contentAsString = helpers.bytesToString(content);
      return contentAsString.contains("\"query\"");
    }
    return false;
  }

  @Override
  public void setMessage(byte[] content, boolean isRequest) {
    // Reset state
    clearAllEditors();
    batchPanel.removeAll();

    burpRequest = BurpRequest.from(content, helpers);
    originalBody = burpRequest.getBodyAsString();

    try {
      GqlRequestParser gqlRequestParser = new GqlRequestParser();
      gqlRequests = gqlRequestParser.parseBatch(originalBody);

      if (gqlRequests.isEmpty()) {
        logger.log("No GraphQL requests found in body – nothing to display.");
        return;
      }

      int idx = 0;
      for (GqlRequest gqlRequest : gqlRequests) {
        createElementTab(idx, gqlRequest);
        idx++;
      }

    } catch (Exception e) {
      logger.log("Failed to parse GraphQL request(s): " + e.getMessage());
      clearAllEditors();
      throw e;
    }
  }

  private void createElementTab(int index, GqlRequest gqlRequest) {
    JTabbedPane elementPanel = new JTabbedPane();

    // Query editor
    ITextEditor txtQuery = callbacks.createTextEditor();
    txtQuery.setEditable(editable);
    if (gqlRequest.getQuery() != null) {
      txtQuery.setText(helpers.stringToBytes(gqlRequest.getQuery()));
    }
    elementPanel.addTab("<html><font color='blue'>Query</font></html>", txtQuery.getComponent());

    // Variables editor
    ITextEditor txtVars = callbacks.createTextEditor();
    txtVars.setEditable(editable);
    if (gqlRequest.getVariables() != null) {
      txtVars.setText(helpers.stringToBytes(gqlRequest.getVariables()));
    }
    elementPanel.addTab("<html><font color='green'>Variables</font></html>", txtVars.getComponent());

    // Injection points (read-only)
    ITextEditor txtIp = callbacks.createTextEditor();
    txtIp.setEditable(false);
    String ips = getInjectionPointsAsString(gqlRequest);
    txtIp.setText(helpers.stringToBytes(ips));
    elementPanel.addTab("<html><font color='orange'>Injection Points</font></html>", txtIp.getComponent());

    batchPanel.addTab("<html><font color='purple'>Req " + (index + 1) + "</font></html>", elementPanel);

    // Keep references so we can later check for modifications
    txtQueries.add(txtQuery);
    txtVariables.add(txtVars);
    txtInjectionPoints.add(txtIp);
  }

  private String getInjectionPointsAsString(GqlRequest gqlRequest) {
    List<GqlQueryInjectionPoint> queryInjectionPoints = new GqlQueryParser()
        .extractInsertationPoints(gqlRequest.getQuery());

    List<GqlVariableInjectionPoint> varInjectionPoints = new GqlVariableParser()
        .extractInsertationPoints(gqlRequest.getVariables());

    StringBuilder builder = new StringBuilder();
    for (GqlQueryInjectionPoint injectionPoint : queryInjectionPoints) {
      builder.append("[query]");
      builder.append(injectionPoint.getName()).append(":");
      builder.append(injectionPoint.getValue()).append(" (");
      builder.append("Line:").append(injectionPoint.getLine()).append(";");
      builder.append("Column:").append(injectionPoint.getColumn()).append(")\n");
    }
    for (GqlVariableInjectionPoint injectionPoint : varInjectionPoints) {
      builder.append("[var]");
      builder.append(injectionPoint.getName()).append(":");
      builder.append(injectionPoint.getValue()).append("\n");
    }
    return builder.toString();
  }

  @Override
  public byte[] getMessage() {
    if (!isModified()) {
      return burpRequest.getMessage();
    }

    List<GqlRequest> modifiedRequests = new ArrayList<>();
    for (int i = 0; i < gqlRequests.size(); i++) {
      ITextEditor qEd = txtQueries.get(i);
      ITextEditor vEd = txtVariables.get(i);
      boolean changed = qEd.isTextModified() || vEd.isTextModified();
      if (changed) {
        GqlRequest mod = new GqlRequest();
        if (qEd.isTextModified()) {
          mod.setQuery(helpers.bytesToString(qEd.getText()));
        }
        if (vEd.isTextModified()) {
          mod.setVariables(helpers.bytesToString(vEd.getText()));
        }
        modifiedRequests.add(mod);
      } else {
        modifiedRequests.add(null); // keep position, no changes
      }
    }

    String newBody;
    GqlEditor editor = new GqlEditor();
    if (gqlRequests.size() == 1) {
      newBody = editor.modify(gqlRequests.get(0), modifiedRequests.get(0));
    } else {
      newBody = editor.modifyBatch(originalBody, modifiedRequests);
    }

    byte[] modifiedMessageBody = helpers.stringToBytes(newBody);
    return ArrayUtils.concat(burpRequest.getHeader(), modifiedMessageBody);
  }

  @Override
  public boolean isModified() {
    for (int i = 0; i < txtQueries.size(); i++) {
      if (txtQueries.get(i).isTextModified() || txtVariables.get(i).isTextModified()) {
        return true;
      }
    }
    return false;
  }

  private void clearAllEditors() {
    for (ITextEditor ed : txtQueries) {
      clearTextField(ed, false);
    }
    for (ITextEditor ed : txtVariables) {
      clearTextField(ed, false);
    }
    for (ITextEditor ed : txtInjectionPoints) {
      clearTextField(ed, false);
    }
    txtQueries.clear();
    txtVariables.clear();
    txtInjectionPoints.clear();
  }

  private void clearTextField(ITextEditor textEditor, boolean editable) {
    textEditor.setText(null);
    textEditor.setEditable(editable);
  }

  private void clearTextField(ITextEditor textEditor) {
    clearTextField(textEditor, false);
  }

  @Override
  public byte[] getSelectedData() {
    return null;
  }
}