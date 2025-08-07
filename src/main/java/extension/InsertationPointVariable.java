package extension;

import burp.BurpExtender;
import burp.IExtensionHelpers;
import burp.IScannerInsertionPoint;
import extension.gql.GqlEditor;
import extension.gql.GqlQueryInjectionPoint;
import extension.gql.GqlRequest;
import extension.gql.GqlVariableInjectionPoint;
import extension.utils.ArrayUtils;
import extension.utils.Logger;

public class InsertationPointVariable implements IScannerInsertionPoint {

  private static Logger logger = BurpExtender.getLogger();
  private IExtensionHelpers helpers;

  private BurpRequest burpRequest;
  private GqlRequest gqlRequest;
  private GqlVariableInjectionPoint insertationPoint;
  private int batchIndex;
  private int batchSize;

  public InsertationPointVariable(IExtensionHelpers helpers, BurpRequest burpRequest, GqlRequest gqlRequest,
      GqlVariableInjectionPoint insertationPoint, int batchIndex, int batchSize) {
    this.helpers = helpers;
    this.burpRequest = burpRequest;
    this.gqlRequest = gqlRequest;
    this.insertationPoint = insertationPoint;
    this.batchIndex = batchIndex;
    this.batchSize = batchSize;
  }

  @Override
  public String getInsertionPointName() {
    return "GraphQLVariable:" + insertationPoint.getName();
  }

  @Override
  public String getBaseValue() {
    return insertationPoint.getValue();
  }

  @Override
  public byte[] buildRequest(byte[] payload) {
    String payloadAsString = helpers.bytesToString(payload);
    GqlEditor editor = new GqlEditor();
    String newBody;

    if (batchSize <= 1) {
      newBody = editor.replaceInVariables(gqlRequest, insertationPoint, payloadAsString);
    } else {
      java.util.List<GqlRequest> mods = new java.util.ArrayList<>();
      for (int i = 0; i < batchSize; i++) {
        mods.add(null);
      }
      GqlRequest mod = new GqlRequest();
      // Build a minimal JSON containing new variable
      mod.setVariables("{\"" + insertationPoint.getName() + "\":\"" + payloadAsString.replace("\"", "\\\"") + "\"}");
      mods.set(batchIndex, mod);
      newBody = editor.modifyBatch(burpRequest.getBodyAsString(), mods);
    }

    logger.log("ParamVar:" + insertationPoint.getName() + ";  Payload:" + payloadAsString);
    byte[] modifiedBody = helpers.stringToBytes(newBody);
    return ArrayUtils.concat(burpRequest.getHeader(), modifiedBody);
  }

  @Override
  public int[] getPayloadOffsets(byte[] payload) {
    // since the payload is being inserted into a multiple escaped data structure its a bit tricky to find out the offsets
    return null;
  }

  @Override
  public byte getInsertionPointType() {
    return INS_EXTENSION_PROVIDED;
  }
}
