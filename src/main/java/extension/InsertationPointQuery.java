package extension;

import burp.BurpExtender;
import burp.IExtensionHelpers;
import burp.IScannerInsertionPoint;
import extension.gql.GqlEditor;
import extension.gql.GqlQueryInjectionPoint;
import extension.gql.GqlRequest;
import extension.utils.ArrayUtils;
import extension.utils.Logger;

public class InsertationPointQuery implements IScannerInsertionPoint {

  private static Logger logger = BurpExtender.getLogger();
  private IExtensionHelpers helpers;

  private BurpRequest burpRequest;
  private GqlRequest gqlRequest;
  private GqlQueryInjectionPoint insertationPoint;
  private int batchIndex;
  private int batchSize;

  public InsertationPointQuery(IExtensionHelpers helpers, BurpRequest burpRequest, GqlRequest gqlRequest,
      GqlQueryInjectionPoint insertationPoint, int batchIndex, int batchSize) {
    this.helpers = helpers;
    this.burpRequest = burpRequest;
    this.gqlRequest = gqlRequest;
    this.insertationPoint = insertationPoint;
    this.batchIndex = batchIndex;
    this.batchSize = batchSize;
  }

  @Override
  public String getInsertionPointName() {
    return "GraphQLQueryParameter:" + insertationPoint.getName();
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
      // Single request – use simple path
      newBody = editor.replaceInQuery(gqlRequest, insertationPoint, payloadAsString);
    } else {
      // Batched request – update only the element at batchIndex
      java.util.List<GqlRequest> mods = new java.util.ArrayList<>();
      for (int i = 0; i < batchSize; i++) {
        mods.add(null);
      }

      // Compute new query string using same logic as GqlEditor.replaceInQuery
      String query = gqlRequest.getQuery();
      String queryBefore = query.substring(0, insertationPoint.getOffset());
      String queryAfter = query.substring(insertationPoint.getOffset() + insertationPoint.getValue().length());
      String escapedPayload = new com.google.gson.Gson().toJson(payloadAsString);
      if (escapedPayload.startsWith("\"")) escapedPayload = escapedPayload.substring(1);
      if (escapedPayload.endsWith("\"")) escapedPayload = escapedPayload.substring(0, escapedPayload.length() - 1);
      String newQuery = queryBefore + escapedPayload + queryAfter;

      GqlRequest mod = new GqlRequest();
      mod.setQuery(newQuery);
      mods.set(batchIndex, mod);

      newBody = editor.modifyBatch(burpRequest.getBodyAsString(), mods);
    }

    logger.log("ParamQuery:" + insertationPoint.getName() + ";  Payload:" + payloadAsString);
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
