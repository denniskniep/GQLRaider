package extension.gql;

import burp.BurpExtender;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonParser;
import extension.utils.Logger;

public class GqlEditor {

  private static Logger logger = BurpExtender.getLogger();

  public String modify(GqlRequest originalRequest, GqlRequest modifiedRequest){
    JsonParser parser = new JsonParser();
    com.google.gson.JsonElement root = parser.parse(originalRequest.getRequestBody());
    JsonObject requestJson;

    if (root.isJsonObject()) {
      requestJson = root.getAsJsonObject();
    } else if (root.isJsonArray() && root.getAsJsonArray().size() > 0 && root.getAsJsonArray().get(0).isJsonObject()) {
      // If the request came in as a batched array, work with the first (and usually only) element
      requestJson = root.getAsJsonArray().get(0).getAsJsonObject();
    } else {
      // Unexpected structure – do not attempt to modify
      logger.log("Unexpected JSON structure while modifying GraphQL request. Returning original body.");
      return originalRequest.getRequestBody();
    }

    modifyProperty(requestJson, GqlRequest.QUERY, modifiedRequest.getQuery());
    modifyProperty(requestJson, GqlRequest.OPERATION_NAME, modifiedRequest.getOperationName());
    modifyVariables(requestJson, modifiedRequest.getVariables());
    return requestJson.toString();
  }

  public String replaceInQuery(GqlRequest originalRequest, GqlQueryInjectionPoint injectionPoint, String payload){
    String query = originalRequest.getQuery();
    String queryBefore = query.substring(0, injectionPoint.getOffset());
    String queryAfter = query.substring(injectionPoint.getOffset() + injectionPoint.getValue().length());
    String escapedPayload = new Gson().toJson(payload);
    escapedPayload = removeLeadingAndTrailingDoubleQuote(escapedPayload);

    String newQuery = queryBefore + escapedPayload + queryAfter;

    return modify(originalRequest, new GqlRequest(null, newQuery, null, null));
  }

  public String replaceInVariables(GqlRequest original, GqlVariableInjectionPoint injectionPoint, String payload) {
    String variables = original.getVariables();
    JsonParser parser = new JsonParser();
    JsonObject vars = parser.parse(variables).getAsJsonObject();
    vars.addProperty(injectionPoint.getName(), payload);

    String newVariables = vars.toString();
    return modify(original, new GqlRequest(null, null, newVariables, null));
  }

  /**
   * Gson serialisation attaches double quotes that we dont need, they must be removed
   */
  private String removeLeadingAndTrailingDoubleQuote(String escapedPayload) {
    if(escapedPayload.startsWith("\"")){
      escapedPayload = escapedPayload.substring(1);
    }

    if(escapedPayload.endsWith("\"")){
      escapedPayload = escapedPayload.substring(0, escapedPayload.length()-1);
    }
    return escapedPayload;
  }

  private void modifyProperty(JsonObject requestJson, String property, String value) {
    if (value != null) {
      try{
        requestJson.addProperty(property, value);
      }catch (Exception e){
        logger.log("Error while modifying "+property+":" + e.getMessage());
      }
    }
  }

  private void modifyVariables(JsonObject requestJson, String variablesJson) {
    if(variablesJson != null) {
      try{
        JsonObject variablesObj = new JsonParser().parse(variablesJson).getAsJsonObject();
        requestJson.add(GqlRequest.VARIABLES, variablesObj);
      }catch (Exception e){
        logger.log("Error while modifying " + GqlRequest.VARIABLES+":" + e.getMessage());
      }
    }
  }

  /**
   * Modify a batched GraphQL request body (array of objects). Each element in {@code modifiedRequests}
   * corresponds to the element at the same index in the original array. If the original body was
   * a single object, it will be treated as an array of length 1 for the purpose of modification
   * and will be serialised back as a single object if that was the original format.
   */
  public String modifyBatch(String originalBatchBody, java.util.List<GqlRequest> modifiedRequests) {
    JsonParser parser = new JsonParser();
    JsonElement root = parser.parse(originalBatchBody);
    boolean wasSingleObject = false;
    JsonArray rootArray;

    if (root.isJsonArray()) {
      rootArray = root.getAsJsonArray();
    } else if (root.isJsonObject()) {
      // Wrap single object into array for uniform processing
      rootArray = new JsonArray();
      rootArray.add(root.getAsJsonObject());
      wasSingleObject = true;
    } else {
      logger.log("Unexpected JSON structure while modifying batch GraphQL request. Returning original body.");
      return originalBatchBody;
    }

    int size = java.lang.Math.min(rootArray.size(), modifiedRequests.size());
    for (int i = 0; i < size; i++) {
      JsonObject element = rootArray.get(i).getAsJsonObject();
      GqlRequest modified = modifiedRequests.get(i);
      if (modified == null) {
        continue;
      }
      modifyProperty(element, GqlRequest.QUERY, modified.getQuery());
      modifyProperty(element, GqlRequest.OPERATION_NAME, modified.getOperationName());
      modifyVariables(element, modified.getVariables());
    }

    // Serialise back in the same structure the client sent
    if (wasSingleObject) {
      return rootArray.get(0).toString();
    }
    return rootArray.toString();
  }
}
